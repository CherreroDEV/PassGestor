//! Formato binario, autenticacion y manipulacion.
use super::*;
use crate::crypto::{PRODUCTION_LIMITS, unwrap_dek};
use crate::format::*;
use crate::model::Payload;
use crate::vault::{new_keys, open_bytes, open_with_dek, seal};
use crate::{Key32, RecoveryKey, Secret};
use proptest::prelude::*;
use std::sync::LazyLock;

struct Sample {
    file: Vec<u8>,
    header: Header,
    dek: Key32,
    recovery: RecoveryKey,
    payload: Payload,
}

static SAMPLE: LazyLock<Sample> = LazyLock::new(|| {
    let mut rng = SeededRng::new(7);
    let mut payload = Payload::new("Prueba", 1);
    payload.add(login("correo"), 1).unwrap();
    let (header, dek, recovery) = new_keys(&mut rng, [9; 16], &pw(PASSWORD), CHEAP, true).unwrap();
    let (header, file) = seal(&mut rng, &header, &dek, &payload).unwrap();
    Sample { file, header, dek, recovery: recovery.unwrap(), payload }
});

fn open(file: &[u8], password: &str) -> Result<Payload> {
    open_bytes(file.to_vec(), SlotType::Password, password.as_bytes()).map(|(_, _, p)| p)
}

fn open_recovery(file: &[u8]) -> Result<Payload> {
    open_bytes(file.to_vec(), SlotType::Recovery, SAMPLE.recovery.bytes()).map(|(_, _, p)| p)
}

fn flipped(bit: usize) -> Vec<u8> {
    let mut file = SAMPLE.file.clone();
    file[bit / 8] ^= 1 << (bit % 8);
    file
}

#[test]
fn opens_with_password_and_with_recovery_key() {
    assert_eq!(open(&SAMPLE.file, PASSWORD).unwrap(), SAMPLE.payload);
    assert_eq!(open_recovery(&SAMPLE.file).unwrap(), SAMPLE.payload);
}

#[test]
fn layout_matches_specification() {
    let (f, h) = (&SAMPLE.file, &SAMPLE.header);
    assert_eq!(f[0..8], [0x89, 0x50, 0x47, 0x56, 0x0D, 0x0A, 0x1A, 0x0A]);
    assert_eq!(f[8..16], [1, 0, 0x40, 0x01, 1, 2, 0, 0]);
    assert_eq!(f[16..32], [9; 16]);
    assert_eq!(f[32..48], [1, 1, 0, 0, 32, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0]);
    assert_eq!(
        (&f[48..80], &f[80..104], &f[104..152]),
        (&h.password.salt[..], &h.password.wrap_nonce[..], &h.password.wrapped[..])
    );
    assert_eq!(f[152..160], [0; 8]);
    assert_eq!(f[160..162], [2, 1]);
    assert_eq!(f[288..312], h.payload_nonce);
    assert_eq!(f[312..320], ((f.len() - 320) as u64).to_le_bytes());
}

/// Los 2560 bits de la cabecera, por ambas vias de apertura.
#[test]
fn every_header_bit_is_authenticated() {
    for bit in 0..HEADER_LEN * 8 {
        let file = flipped(bit);
        assert!(open(&file, PASSWORD).is_err(), "bit {bit} (contrasena)");
        assert!(open_recovery(&file).is_err(), "bit {bit} (recuperacion)");
    }
}

/// Un cambio en el slot que no se usa solo puede detectarlo el AAD del payload.
#[test]
fn unused_slot_is_covered_by_payload_aad() {
    for byte in [176, 208, 232, 264] {
        assert_eq!(open(&flipped(byte * 8), PASSWORD), Err(Error::Tampered));
    }
    for byte in [48, 80, 104, 136] {
        assert_eq!(open_recovery(&flipped(byte * 8)), Err(Error::Tampered));
    }
}

/// Inicio, tag completo y 3000 posiciones repartidas por el ciphertext.
#[test]
fn payload_bits_are_authenticated() {
    let (start, end) = (HEADER_LEN * 8, SAMPLE.file.len() * 8);
    let step = (end - start) / 3000;
    let bits = (start..start + 512).chain((start..end).step_by(step)).chain(end - 128..end);
    for bit in bits {
        assert_eq!(open_with_dek(flipped(bit), &SAMPLE.dek).unwrap_err(), Error::Tampered, "bit {bit}");
    }
}

#[test]
fn wrong_password_is_rejected() {
    for p in ["", "caballo-correcto-grapa-bateri", "Caballo-correcto-grapa-bateria", "caballo-correcto-grapa-bateria "]
    {
        assert_eq!(open(&SAMPLE.file, p), Err(Error::UnlockFailed));
    }
}

#[test]
fn truncated_or_extended_files_are_rejected() {
    let f = &SAMPLE.file;
    for len in [0, 7, 8, 31, 32, 319, 320, 336, MIN_FILE - 1, f.len() - 1, f.len() - BLOCK] {
        assert!(open(&f[..len.min(f.len() - 1)], PASSWORD).is_err(), "longitud {len}");
    }
    for extra in [1, 16, BLOCK] {
        let mut long = f.clone();
        long.resize(f.len() + extra, 0);
        assert!(open(&long, PASSWORD).is_err());
    }
}

#[test]
fn swapped_slots_are_rejected() {
    let mut f = SAMPLE.file.clone();
    let (a, b) = f[32..288].split_at_mut(SLOT_LEN);
    a.swap_with_slice(b);
    assert_eq!(open(&f, PASSWORD), Err(Error::MalformedHeader));
}

#[test]
fn erasing_the_recovery_slot_is_detected() {
    let mut f = SAMPLE.file.clone();
    f[160..288].fill(0);
    assert_eq!(open(&f, PASSWORD), Err(Error::Tampered));
}

#[test]
fn header_and_payload_of_different_saves_do_not_mix() {
    let (_, other) = seal(&mut SeededRng::new(8), &SAMPLE.header, &SAMPLE.dek, &SAMPLE.payload).unwrap();
    let n = other.len().min(SAMPLE.file.len());
    let mut mixed = other[..HEADER_LEN].to_vec();
    mixed.extend_from_slice(&SAMPLE.file[HEADER_LEN..n]);
    assert!(open_with_dek(mixed, &SAMPLE.dek).is_err());
}

#[test]
fn production_kdf_limits() {
    let ok = |m_cost, t_cost, p_cost| KdfParams { m_cost, t_cost, p_cost }.validate_with(&PRODUCTION_LIMITS).is_ok();
    let d = KdfParams::default();
    assert_eq!((d.m_cost, d.t_cost, d.p_cost), (131_072, 3, 4));
    assert!(ok(131_072, 3, 4) && ok(65_536, 3, 1) && ok(1_048_576, 16, 8));
    for (m, t, p) in [
        (65_535, 3, 4),
        (1_048_577, 3, 4),
        (u32::MAX, 3, 4),
        (131_072, 2, 4),
        (131_072, 17, 4),
        (131_072, 3, 0),
        (131_072, 3, 9),
    ] {
        assert!(!ok(m, t, p), "{m} {t} {p}");
    }
}

/// Guardar no toca los slots, regenera el nonce y autentica la cabecera nueva.
#[test]
fn sealing_keeps_slots_and_renews_only_the_payload_nonce() {
    let h = &SAMPLE.header;
    let recovery = h.recovery.as_ref().unwrap();
    assert_ne!(h.payload_nonce, h.password.wrap_nonce);
    assert_ne!(h.payload_nonce, recovery.wrap_nonce);
    assert_ne!(h.password.wrap_nonce, recovery.wrap_nonce);
    assert_ne!(h.password.salt, recovery.salt);

    let mut nonces = std::collections::HashSet::new();
    for _ in 0..200 {
        let (next, file) = seal(&mut getrandom::SysRng, h, &SAMPLE.dek, &SAMPLE.payload).unwrap();
        assert_eq!(file[..288], SAMPLE.file[..288]);
        assert!(nonces.insert(next.payload_nonce), "nonce repetido");
        assert!(open_with_dek(file, &SAMPLE.dek).is_ok());
    }
}

#[test]
fn rng_failure_aborts() {
    assert_eq!(seal(&mut BrokenRng, &SAMPLE.header, &SAMPLE.dek, &SAMPLE.payload).unwrap_err(), Error::Rng);
    assert_eq!(new_keys(&mut BrokenRng, [0; 16], &pw(PASSWORD), CHEAP, false).unwrap_err(), Error::Rng);
}

#[test]
fn padding_hides_size_and_entry_count() {
    let mut sizes = std::collections::BTreeSet::new();
    for count in [0, 1, 10, 50] {
        let mut p = Payload::new("x", 1);
        for _ in 0..count {
            p.add(login("entrada"), 1).unwrap();
        }
        for seed in 0..40 {
            let (_, f) = seal(&mut SeededRng::new(seed), &SAMPLE.header, &SAMPLE.dek, &p).unwrap();
            sizes.insert((count, (f.len() - HEADER_LEN - TAG_LEN) / BLOCK));
        }
    }
    // 0 y 50 entradas producen exactamente los mismos cuatro tamanos posibles.
    let expected: Vec<_> = [0, 1, 10, 50].iter().flat_map(|c| (1..=4).map(move |b| (*c, b))).collect();
    assert_eq!(sizes.into_iter().collect::<Vec<_>>(), expected);
    assert_eq!(padded_len(MAX_CONTENT, 3), 76 * 1024 * 1024);
}

#[test]
fn newer_schema_and_unknown_fields_are_refused() {
    let mut p = SAMPLE.payload.clone();
    p.schema = crate::model::SCHEMA + 1;
    let (_, f) = seal(&mut SeededRng::new(1), &SAMPLE.header, &SAMPLE.dek, &p).unwrap();
    assert_eq!(open(&f, PASSWORD), Err(Error::UnsupportedSchema));
}

#[test]
fn wrong_slot_secret_does_not_cross_over() {
    let h = &SAMPLE.header;
    assert!(unwrap_dek(&h.vault_id, h.recovery.as_ref().unwrap(), PASSWORD.as_bytes()).is_err());
    assert!(unwrap_dek(&h.vault_id, &h.password, SAMPLE.recovery.bytes()).is_err());
    // El vault_id forma parte del AAD de la envoltura.
    assert!(unwrap_dek(&[0; 16], &h.password, PASSWORD.as_bytes()).is_err());
}

#[test]
fn secrets_never_appear_in_debug_output() {
    let mut e = login("t");
    login_mut(&mut e).password = Secret::new("SUPERSECRETO");
    e.notes = Secret::new("SUPERSECRETO");
    let text = format!("{e:?} {:?} {:?}", SAMPLE.dek, SAMPLE.recovery);
    assert!(text.contains("REDACTED") && !text.contains("SUPERSECRETO"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn parsing_arbitrary_bytes_never_panics(mut data in proptest::collection::vec(any::<u8>(), 0..2048), valid_prefix: bool) {
        if valid_prefix {
            let n = data.len().min(32);
            data[..n].copy_from_slice(&SAMPLE.file[..n]);
        }
        prop_assert!(Header::parse(&data).is_err());
    }

    #[test]
    fn corrupted_header_region_never_panics(at in 8usize..320, patch in proptest::collection::vec(any::<u8>(), 1..64)) {
        let mut f = SAMPLE.file.clone();
        let end = (at + patch.len()).min(HEADER_LEN);
        f[at..end].copy_from_slice(&patch[..end - at]);
        if f != SAMPLE.file {
            prop_assert!(open(&f, PASSWORD).is_err());
        }
    }

    #[test]
    fn payload_round_trips(title in any::<String>(), secret in any::<String>(), notes in any::<String>(), bits in 0f64..1000.0, seed: u64) {
        let mut p = Payload::new("x", 1);
        let mut e = login(&title);
        login_mut(&mut e).password = Secret::new(&secret);
        e.notes = Secret::new(&notes);
        login_mut(&mut e).password_origin = crate::model::PasswordOrigin::Generated { entropy_bits: bits };
        p.add(e, 1).unwrap();
        let (_, f) = seal(&mut SeededRng::new(seed), &SAMPLE.header, &SAMPLE.dek, &p).unwrap();
        prop_assert_eq!(open_with_dek(f, &SAMPLE.dek).unwrap().1, p);
    }

    #[test]
    fn recovery_key_text_round_trips(seed: u64) {
        let key = RecoveryKey::random(&mut SeededRng::new(seed)).unwrap();
        let text = key.to_text();
        prop_assert_eq!(text.expose().len(), 44);
        let sloppy = text.expose().to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l");
        let parsed = RecoveryKey::parse(&sloppy).unwrap();
        prop_assert_eq!(parsed.bytes(), key.bytes());
    }
}

#[test]
fn recovery_key_typos_are_detected() {
    let text = SAMPLE.recovery.to_text();
    let good = text.expose();
    let mut missed = 0;
    for (i, c) in good.char_indices().filter(|(_, c)| *c != '-') {
        let mut typo = good.to_owned();
        typo.replace_range(i..=i, if c == 'A' { "B" } else { "A" });
        missed += usize::from(RecoveryKey::parse(&typo).is_ok());
    }
    assert_eq!(missed, 0);
    assert!(
        RecoveryKey::parse("").is_err() && RecoveryKey::parse(&good[..40]).is_err() && RecoveryKey::parse("ñ").is_err()
    );
}
