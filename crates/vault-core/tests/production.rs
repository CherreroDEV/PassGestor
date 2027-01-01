//! Pruebas contra la API publica, compiladas **sin** `cfg(test)`: usan los
//! parametros reales de Argon2id y no pueden rebajarlos.
#![allow(clippy::unwrap_used, clippy::print_stdout)]
use secrecy::SecretString;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Instant;
use vault_core::model::{Entry, PasswordOrigin, TotpConfig};
use vault_core::storage::StdFs;
use vault_core::{Error, KdfParams, RecoveryKey, Secret, Session};

const GOLDEN: &[u8] = include_bytes!("data/golden_v1.vault");
const GOLDEN_PASSWORD: &str = "contraseña-de-referencia-nº1";
const GOLDEN_RECOVERY: &str = include_str!("data/golden_v1.recovery.txt");

fn pw(s: &str) -> SecretString {
    SecretString::from(s)
}

fn open(path: &Path, password: &str) -> vault_core::Result<Session> {
    Session::open(Arc::new(StdFs), path, &pw(password))
}

fn open_bytes(bytes: &[u8]) -> vault_core::Result<Session> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("g.vault");
    std::fs::write(&path, bytes).unwrap();
    open(&path, GOLDEN_PASSWORD)
}

/// Compatibilidad: este archivo debe poder abrirse siempre.
#[test]
fn golden_file_opens_with_password() {
    let s = open_bytes(GOLDEN).unwrap();
    assert_eq!(s.kdf_params(), KdfParams { m_cost: 131_072, t_cost: 3, p_cost: 4 });
    let p = s.payload();
    assert_eq!((p.name.as_str(), p.entries.len()), ("Referencia", 1));
    let e = &p.entries[0];
    assert_eq!((e.title.as_str(), e.password.expose()), ("Correo", "p\"ñ\\1"));
    assert_eq!(e.totp.as_ref().unwrap().code_at(59).unwrap().code.expose(), "94287082");
}

#[test]
fn golden_file_opens_with_recovery_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("g.vault");
    std::fs::write(&path, GOLDEN).unwrap();
    let key = RecoveryKey::parse(GOLDEN_RECOVERY).unwrap();
    let (s, next) = Session::recover(Arc::new(StdFs), &path, &key, &pw("otra contraseña bien larga")).unwrap();
    assert_eq!(s.payload().entries.len(), 1);
    assert_ne!(next.to_text().expose(), GOLDEN_RECOVERY.trim());
}

/// Un archivo hostil se rechaza antes de reservar memoria o calcular nada.
#[test]
fn abusive_or_weak_kdf_parameters_are_refused_immediately() {
    for (offset, value) in [(36, u32::MAX), (36, 32), (36, 65_535), (40, 1), (40, u32::MAX), (44, 0), (44, 255)] {
        let mut file = GOLDEN.to_vec();
        file[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        let start = Instant::now();
        assert_eq!(open_bytes(&file).unwrap_err(), Error::KdfParamsOutOfRange, "{offset} {value}");
        assert!(start.elapsed().as_millis() < 500);
    }
    let dir = tempfile::tempdir().unwrap();
    let weak = KdfParams { m_cost: 32, t_cost: 1, p_cost: 1 };
    let r = Session::create(Arc::new(StdFs), &dir.path().join("x.vault"), "x", &pw(GOLDEN_PASSWORD), weak, false);
    assert_eq!(r.unwrap_err(), Error::KdfParamsOutOfRange);
}

/// El bloqueo funciona entre procesos y desaparece si el proceso muere.
#[test]
fn lock_works_across_processes_and_survives_a_crash() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("g.vault");
    std::fs::write(&path, GOLDEN).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_process_holds_the_vault", "--ignored", "--nocapture"])
        .env("PASSGESTOR_TEST_VAULT", &path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let out = BufReader::new(child.stdout.take().unwrap());
    let ready = out.lines().map_while(Result::ok).any(|l| l.contains("BOVEDA-ABIERTA"));
    assert!(ready, "el proceso hijo no abrio la boveda");
    assert_eq!(open(&path, GOLDEN_PASSWORD).unwrap_err(), Error::InUse);
    // Muerte abrupta: no se ejecuta ningun destructor.
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(open(&path, GOLDEN_PASSWORD).is_ok());
}

#[test]
#[ignore = "auxiliar: lo lanza lock_works_across_processes_and_survives_a_crash"]
fn child_process_holds_the_vault() {
    let Ok(path) = std::env::var("PASSGESTOR_TEST_VAULT") else { return };
    let _session = open(Path::new(&path), GOLDEN_PASSWORD).unwrap();
    println!("\nBOVEDA-ABIERTA");
    std::io::stdout().flush().unwrap();
    let _ = std::io::stdin().read(&mut [0]);
}

#[test]
#[ignore = "medicion: cargo test --release -p vault-core --test production unlock_time -- --ignored --nocapture"]
fn unlock_time() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("g.vault");
    std::fs::write(&path, GOLDEN).unwrap();
    let mut ms: Vec<u128> = (0..15)
        .map(|_| {
            let t = Instant::now();
            drop(open(&path, GOLDEN_PASSWORD).unwrap());
            t.elapsed().as_millis()
        })
        .collect();
    ms.sort_unstable();
    println!("desbloqueo (ms): min {} / mediana {} / max {}", ms[0], ms[7], ms[14]);
}

#[test]
#[ignore = "regenera el archivo de referencia; solo si se publica un formato nuevo"]
fn generate_golden_file() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let path = data.join("golden_v1.vault");
    assert!(!path.exists(), "borralo a mano si de verdad quieres regenerarlo");
    let (mut s, key) =
        Session::create(Arc::new(StdFs), &path, "Referencia", &pw(GOLDEN_PASSWORD), KdfParams::default(), true)
            .unwrap();
    s.transact(|p| {
        let mut e = Entry::default();
        "Correo".clone_into(&mut e.title);
        e.password = Secret::new("p\"ñ\\1");
        e.password_origin = PasswordOrigin::Generated { entropy_bits: 130.925_867_010_866_23 };
        e.totp = Some(TotpConfig::parse("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8")?);
        p.add(e, 1_700_000_000).map(drop)
    })
    .unwrap();
    s.purge_backups(&pw(GOLDEN_PASSWORD)).unwrap();
    std::fs::write(data.join("golden_v1.recovery.txt"), key.unwrap().to_text().expose()).unwrap();
}
