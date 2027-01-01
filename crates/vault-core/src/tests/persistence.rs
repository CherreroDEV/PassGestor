//! Sesion, guardado atomico, copias y concurrencia.
use super::*;
use crate::format::SlotType;
use crate::storage::{VaultFs, expired, list_backups, reject_unc};
use crate::vault::{open_bytes, open_with_dek, restore_backup};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

fn titles(s: &Session) -> Vec<String> {
    s.payload().entries.iter().map(|e| e.title.clone()).collect()
}

fn files(f: &Fixture) -> Vec<String> {
    let mut v: Vec<String> =
        std::fs::read_dir(f._dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

#[test]
fn create_save_and_reopen() {
    let f = Fixture::new();
    let mut s = f.create();
    add(&mut s, "uno").unwrap();
    let saved = s.payload().clone();
    drop(s);
    let s = f.open(PASSWORD).unwrap();
    assert_eq!(*s.payload(), saved);
    assert_eq!(s.payload().revision, 1, "crear es la revision 0");
    drop(s);
    assert_eq!(f.open(OTHER).unwrap_err(), Error::UnlockFailed);
}

/// Guardado normal: slots identicos, nonce nuevo, cabecera actualizada como AAD.
/// `Session` no almacena la KEK, asi que no podria reenvolver la DEK.
#[test]
fn saving_does_not_need_the_kek() {
    let f = Fixture::new();
    let mut s = f.create();
    let before = f.bytes();
    add(&mut s, "uno").unwrap();
    let after = f.bytes();
    assert_eq!(before[..288], after[..288], "prefijo y slots intactos");
    assert_ne!(before[288..312], after[288..312], "payload_nonce renovado");
    // La cabecera antigua ya no autentica el contenido nuevo.
    let mut mixed = after.clone();
    mixed[288..312].copy_from_slice(&before[288..312]);
    assert_eq!(open_bytes(mixed, SlotType::Password, PASSWORD.as_bytes()).unwrap_err(), Error::Tampered);
}

#[test]
fn changing_password_rotates_the_dek() {
    let f = Fixture::new();
    let (mut s, old_recovery) = Session::create(Arc::new(StdFs), &f.path, "P", &pw(PASSWORD), CHEAP, true).unwrap();
    add(&mut s, "uno").unwrap();
    let (_, old_dek, _) = open_bytes(f.bytes(), SlotType::Password, PASSWORD.as_bytes()).unwrap();
    assert_eq!(s.change_password(&pw(OTHER), &pw(OTHER)).unwrap_err(), Error::UnlockFailed);
    let new_recovery = s.change_password(&pw(PASSWORD), &pw(OTHER)).unwrap().unwrap();
    // La sesion sigue operativa con la DEK nueva.
    add(&mut s, "dos").unwrap();
    drop(s);

    assert_eq!(open_with_dek(f.bytes(), &old_dek).unwrap_err(), Error::Tampered, "la DEK antigua no sirve");
    assert_eq!(f.open(PASSWORD).unwrap_err(), Error::UnlockFailed);
    let old = old_recovery.unwrap();
    assert_eq!(Session::recover(Arc::new(StdFs), &f.path, &old, &pw(OTHER)).unwrap_err(), Error::UnlockFailed);
    assert_eq!(titles(&f.open(OTHER).unwrap()), ["uno", "dos"]);
    assert!(Session::recover(Arc::new(StdFs), &f.path, &new_recovery, &pw(PASSWORD)).is_ok());
}

#[test]
fn recovery_forces_new_password_and_new_key() {
    let f = Fixture::new();
    let (s, key) = Session::create(Arc::new(StdFs), &f.path, "P", &pw(PASSWORD), CHEAP, true).unwrap();
    drop(s);
    let key = key.unwrap();
    let (s, next) = Session::recover(Arc::new(StdFs), &f.path, &key, &pw(OTHER)).unwrap();
    drop(s);
    assert_ne!(key.bytes(), next.bytes());
    assert!(f.open(OTHER).is_ok());
    assert!(f.open(PASSWORD).is_err());
    assert!(Session::recover(Arc::new(StdFs), &f.path, &key, &pw(OTHER)).is_err());
}

#[test]
fn recovery_can_be_enabled_and_revoked() {
    let f = Fixture::new();
    let mut s = f.create();
    assert!(!s.has_recovery());
    let key = s.set_recovery(&pw(PASSWORD), true).unwrap().unwrap();
    let (_, dek, _) = open_bytes(f.bytes(), SlotType::Recovery, key.bytes()).unwrap();
    assert!(s.set_recovery(&pw(PASSWORD), false).unwrap().is_none());
    assert_eq!(open_bytes(f.bytes(), SlotType::Recovery, key.bytes()).unwrap_err(), Error::NoRecovery);
    assert_eq!(open_with_dek(f.bytes(), &dek).unwrap_err(), Error::Tampered);
    drop(s);
    assert!(f.open(PASSWORD).is_ok());
}

#[test]
fn kdf_upgrade_and_export() {
    let f = Fixture::new();
    let mut s = f.create();
    add(&mut s, "uno").unwrap();
    let stronger = KdfParams { m_cost: 64, t_cost: 2, p_cost: 4 };
    s.upgrade_kdf(&pw(PASSWORD), stronger).unwrap();
    assert!(s.upgrade_kdf(&pw(PASSWORD), KdfParams { m_cost: 1 << 30, ..stronger }).is_err());
    let out = f._dir.path().join("copia.vault");
    s.export(&out, &pw(PASSWORD), &pw(OTHER)).unwrap();
    assert_eq!(s.export(&out, &pw(PASSWORD), &pw(OTHER)).unwrap_err(), Error::AlreadyExists);
    let copy = Session::open(Arc::new(StdFs), &out, &pw(OTHER)).unwrap();
    assert_eq!(titles(&copy), ["uno"]);
    assert_ne!(copy.vault_id(), s.vault_id());
    drop(s);
    assert_eq!(f.open(PASSWORD).unwrap().kdf_params(), stronger);
}

#[test]
fn password_is_unicode_normalized() {
    let f = Fixture::new();
    let nfc = "contrase\u{f1}a maestra \u{e1}rbol";
    let nfd = "contrasen\u{303}a maestra a\u{301}rbol";
    drop(Session::create(Arc::new(StdFs), &f.path, "P", &pw(nfd), CHEAP, false).unwrap());
    assert!(f.open(nfc).is_ok());
}

#[test]
fn weak_master_passwords_are_refused() {
    let f = Fixture::new();
    for weak in ["", "corta", "123456789012", "passwordpassword", "aaaaaaaaaaaaaaaa"] {
        let r = Session::create(Arc::new(StdFs), &f.path, "P", &pw(weak), CHEAP, false);
        assert_eq!(r.unwrap_err(), Error::WeakPassword, "{weak}");
    }
    assert!(files(&f).is_empty());
}

#[test]
fn create_never_overwrites() {
    let f = Fixture::new();
    std::fs::write(&f.path, b"algo importante").unwrap();
    let r = Session::create(Arc::new(StdFs), &f.path, "P", &pw(PASSWORD), CHEAP, false);
    assert_eq!(r.unwrap_err(), Error::AlreadyExists);
    assert_eq!(f.bytes(), b"algo importante");
}

#[test]
fn sensitive_operations_require_the_current_password() {
    let f = Fixture::new();
    let mut s = f.create();
    add(&mut s, "uno").unwrap();
    let before = f.bytes();
    let out = f._dir.path().join("copia.vault");
    let wrong = pw(OTHER);
    assert_eq!(s.verify_password(&wrong), Err(Error::UnlockFailed));
    assert_eq!(s.change_password(&wrong, &pw(OTHER)).unwrap_err(), Error::UnlockFailed);
    assert_eq!(s.set_recovery(&wrong, true).unwrap_err(), Error::UnlockFailed);
    assert_eq!(s.set_recovery(&wrong, false).unwrap_err(), Error::UnlockFailed);
    assert_eq!(s.upgrade_kdf(&wrong, CHEAP), Err(Error::UnlockFailed));
    assert_eq!(s.export(&out, &wrong, &pw(OTHER)), Err(Error::UnlockFailed));
    assert_eq!(s.purge_backups(&wrong), Err(Error::UnlockFailed));
    assert_eq!(f.bytes(), before);
    assert!(!out.exists() && !list_backups(&f.path).is_empty());
}

// ---- Concurrencia ----

#[test]
fn second_open_is_refused_until_the_first_closes() {
    let f = Fixture::new();
    let s = f.create();
    assert_eq!(f.open(PASSWORD).unwrap_err(), Error::InUse);
    // Otro alias de la misma ruta comparte el bloqueo.
    let alias = f._dir.path().join(".").join("personal.vault");
    assert_eq!(Session::open(Arc::new(StdFs), &alias, &pw(PASSWORD)).unwrap_err(), Error::InUse);
    assert_eq!(restore_backup(&StdFs, &f.path, 1, &pw(PASSWORD)).unwrap_err(), Error::InUse);
    drop(s);
    assert!(f.open(PASSWORD).is_ok());
    assert_eq!(files(&f), ["personal.vault"], "el archivo de bloqueo desaparece");
}

#[test]
fn only_one_of_many_parallel_opens_wins() {
    let f = Fixture::new();
    drop(f.create());
    for _ in 0..20 {
        let start = std::sync::Barrier::new(8);
        let finish = std::sync::Barrier::new(8);
        let winners = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    let result = f.open(PASSWORD);
                    match &result {
                        Ok(_) => _ = winners.fetch_add(1, SeqCst),
                        Err(e) => assert_eq!(*e, Error::InUse),
                    }
                    finish.wait();
                });
            }
        });
        assert_eq!(winners.load(SeqCst), 1);
    }
}

#[test]
fn external_modification_is_not_overwritten() {
    let f = Fixture::new();
    let mut s = f.create();
    let first = f.bytes();
    add(&mut s, "uno").unwrap();
    std::fs::write(&f.path, &first).unwrap();
    assert_eq!(add(&mut s, "dos").unwrap_err(), Error::Conflict);
    assert_eq!(f.bytes(), first);
    std::fs::remove_file(&f.path).unwrap();
    assert_eq!(add(&mut s, "dos").unwrap_err(), Error::Conflict);
    assert_eq!(titles(&s), ["uno"], "la memoria conserva lo ultimo guardado");
}

// ---- Fallos de escritura ----

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    /// Falla una sola operacion y el programa sigue.
    Once,
    /// Corte electrico: la escritura queda a medias y no se ejecuta nada mas.
    PowerLoss,
    /// La operacion se completa, pero el sistema informa de un error.
    DoneButReported,
    /// La escritura termina "bien" con datos corruptos.
    SilentCorruption,
}

struct FaultyFs {
    fault: Fault,
    at: usize,
    count: AtomicUsize,
}

impl FaultyFs {
    fn step<T>(&self, run: impl FnOnce() -> io::Result<T>, partial: impl FnOnce()) -> io::Result<T> {
        let n = self.count.fetch_add(1, SeqCst);
        let fail = || Err(io::ErrorKind::Other.into());
        match self.fault {
            Fault::Once if n == self.at => fail(),
            Fault::PowerLoss if n == self.at => {
                partial();
                fail()
            }
            Fault::PowerLoss if n > self.at => fail(),
            Fault::DoneButReported if n == self.at => run().and_then(|_| fail()),
            _ => run(),
        }
    }
}

impl VaultFs for FaultyFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.step(|| StdFs.read(path), || ())
    }
    fn write_new_synced(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        if self.fault == Fault::SilentCorruption && self.count.load(SeqCst) == self.at {
            self.count.fetch_add(1, SeqCst);
            let mut bad = data.to_vec();
            bad[data.len() / 2] ^= 1;
            return StdFs.write_new_synced(path, &bad);
        }
        self.step(|| StdFs.write_new_synced(path, data), || std::fs::write(path, &data[..data.len() / 2]).unwrap())
    }
    fn replace(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.step(|| StdFs.replace(from, to), || ())
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        self.step(|| StdFs.remove(path), || ())
    }
}

/// Inyecta cada tipo de fallo en cada operacion de disco de un guardado.
#[test]
fn a_fault_at_any_step_leaves_a_valid_vault() {
    for fault in [Fault::Once, Fault::PowerLoss, Fault::DoneButReported, Fault::SilentCorruption] {
        let (mut failures, mut at) = (0, 0);
        loop {
            let f = Fixture::new();
            let mut s = f.create();
            // Suficientes copias como para que el guardado tambien purgue.
            (0..6).for_each(|i| add(&mut s, &format!("base{i}")).unwrap());
            drop(s);
            let base = f.bytes();

            let fs = Arc::new(FaultyFs { fault, at: usize::MAX, count: AtomicUsize::new(0) });
            let mut s = Session::open(fs.clone(), &f.path, &pw(PASSWORD)).unwrap();
            let used = fs.count.load(SeqCst);
            drop(s);
            let fs = Arc::new(FaultyFs { fault, at: used + at, count: AtomicUsize::new(0) });
            s = Session::open(fs.clone(), &f.path, &pw(PASSWORD)).unwrap();
            let result = add(&mut s, "nueva");
            let steps = fs.count.load(SeqCst) - used;
            let in_memory = titles(&s).len();
            drop(s);

            let disk = f.open(PASSWORD).unwrap_or_else(|e| panic!("{fault:?} en {at}: {e}"));
            let on_disk = titles(&disk).len();
            let context = format!("{fault:?} en la operacion {at}");
            match &result {
                Ok(()) => assert_eq!((on_disk, in_memory), (7, 7), "{context}"),
                Err(_) => {
                    failures += 1;
                    assert_eq!(in_memory, 6, "{context}");
                    if fault == Fault::DoneButReported {
                        assert!(on_disk == 6 || on_disk == 7, "{context}");
                    } else {
                        assert_eq!(on_disk, 6, "{context}");
                        assert_eq!(f.bytes(), base, "{context}: original intacto");
                    }
                }
            }
            drop(disk);
            assert!(!files(&f).iter().any(|n| n.ends_with(".tmp")), "{context}: temporales limpiados al abrir");
            if at >= steps {
                break;
            }
            at += 1;
        }
        // 1 lectura + temporal (2) + copia (3) + renombrado: 7 pasos criticos.
        let expected = if fault == Fault::SilentCorruption { 2 } else { 7 };
        assert_eq!(failures, expected, "{fault:?}");
    }
}

#[test]
fn a_failed_save_can_be_retried() {
    let f = Fixture::new();
    drop(f.create());
    let fs = Arc::new(FaultyFs { fault: Fault::Once, at: 3, count: AtomicUsize::new(0) });
    let mut s = Session::open(fs, &f.path, &pw(PASSWORD)).unwrap();
    assert!(add(&mut s, "uno").is_err());
    add(&mut s, "uno").unwrap();
    drop(s);
    assert_eq!(titles(&f.open(PASSWORD).unwrap()), ["uno"]);
}

// ---- Copias de seguridad ----

#[test]
fn backups_can_be_restored_even_if_the_vault_is_destroyed() {
    let f = Fixture::new();
    let mut s = f.create();
    add(&mut s, "uno").unwrap();
    add(&mut s, "dos").unwrap();
    drop(s);
    std::fs::write(&f.path, b"basura").unwrap();
    assert_eq!(f.open(PASSWORD).unwrap_err(), Error::NotAVault);
    let latest = list_backups(&f.path)[0].id;
    assert_eq!(restore_backup(&StdFs, &f.path, latest, &pw(OTHER)).unwrap_err(), Error::UnlockFailed);
    restore_backup(&StdFs, &f.path, latest, &pw(PASSWORD)).unwrap();
    let mut s = f.open(PASSWORD).unwrap();
    assert_eq!(titles(&s), ["uno"]);
    add(&mut s, "tres").unwrap();
    assert!(s.purge_backups(&pw(OTHER)).is_err());
    assert!(s.purge_backups(&pw(PASSWORD)).unwrap() > 0);
    assert!(list_backups(&f.path).is_empty());
}

#[test]
fn backup_count_is_bounded() {
    let f = Fixture::new();
    let mut s = f.create();
    (0..15).for_each(|i| add(&mut s, &i.to_string()).unwrap());
    // Seis si la prueba cruza la medianoche UTC.
    assert!((5..=6).contains(&list_backups(&f.path).len()));
}

#[test]
fn retention_policy() {
    const DAY: u64 = 86_400_000;
    let now = 100 * DAY + 1000;
    // Tres copias al dia durante 20 dias, de la mas reciente a la mas antigua.
    let ids: Vec<u64> = (0..20).flat_map(|d| (0..3).map(move |i| now - d * DAY - i * 10)).collect();
    let gone = expired(&ids, now);
    let kept: Vec<u64> = ids.iter().copied().filter(|i| !gone.contains(i)).collect();
    let mut expected = ids[..5].to_vec();
    expected.extend((2..7).map(|d| now - d * DAY));
    assert_eq!(kept, expected);
    assert!(expired(&ids[..5], now + 365 * DAY).is_empty(), "las 5 ultimas nunca caducan");
}

#[test]
fn unrelated_files_are_never_touched() {
    let f = Fixture::new();
    let names = [".personal.vault.notas.tmp", "personal.vault.antiguo.bak", ".otro.vault.0123456789abcdef.tmp"];
    names.iter().for_each(|n| std::fs::write(f._dir.path().join(n), b"x").unwrap());
    std::fs::write(f._dir.path().join(".personal.vault.0123456789abcdef.tmp"), b"x").unwrap();
    let mut s = f.create();
    (0..10).for_each(|i| add(&mut s, &i.to_string()).unwrap());
    drop(s);
    drop(f.open(PASSWORD).unwrap());
    let left = files(&f);
    assert!(names.iter().all(|n| left.contains(&(*n).to_owned())));
    assert!(!left.contains(&".personal.vault.0123456789abcdef.tmp".to_owned()));
}

#[cfg(windows)]
#[test]
fn network_paths_are_refused() {
    for p in [
        r"\\servidor\recurso\x.vault",
        r"\\?\UNC\servidor\recurso\x.vault",
        r"\\.\pipe\x",
        "//servidor/recurso/x.vault",
    ] {
        assert_eq!(reject_unc(Path::new(p)), Err(Error::NetworkLocation), "{p}");
        let r = Session::open(Arc::new(StdFs), Path::new(p), &pw(PASSWORD));
        assert_eq!(r.unwrap_err(), Error::NetworkLocation);
    }
    assert!(reject_unc(Path::new(r"C:\x.vault")).is_ok() && reject_unc(Path::new(r"\\?\C:\x.vault")).is_ok());
}
