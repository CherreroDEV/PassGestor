//! Apertura con una clave propia del equipo (Windows Hello).
use super::*;
use crate::DeviceWrap;

const DEVICE: &[u8] = &[0xA7; 256];

fn open(f: &Fixture, wrap: &DeviceWrap, secret: &[u8]) -> Result<Session> {
    Session::open_with_device(Arc::new(StdFs), &f.path, wrap, secret)
}

fn enrolled() -> (Fixture, Session, DeviceWrap) {
    let f = Fixture::new();
    let mut s = f.create();
    add(&mut s, "uno").unwrap();
    let wrap = s.wrap_for_device(&pw(PASSWORD), DEVICE).unwrap();
    (f, s, wrap)
}

#[test]
fn opens_with_the_device_secret_and_keeps_working_after_saves() {
    let (f, mut s, wrap) = enrolled();
    add(&mut s, "dos").unwrap();
    drop(s);
    let mut s = open(&f, &wrap, DEVICE).unwrap();
    assert_eq!(s.payload().entries.len(), 2);
    add(&mut s, "tres").unwrap();
    drop(s);
    assert_eq!(f.open(PASSWORD).unwrap().payload().entries.len(), 3, "la contrasena sigue sirviendo");
}

#[test]
fn enrolling_requires_the_master_password_and_does_not_touch_the_vault() {
    let f = Fixture::new();
    let s = f.create();
    let before = f.bytes();
    assert_eq!(s.wrap_for_device(&pw(OTHER), DEVICE).unwrap_err(), Error::UnlockFailed);
    s.wrap_for_device(&pw(PASSWORD), DEVICE).unwrap();
    assert_eq!(f.bytes(), before, "el formato y el archivo no cambian");
}

#[test]
fn another_device_or_vault_cannot_use_the_key() {
    let (f, s, wrap) = enrolled();
    drop(s);
    let mut other = DEVICE.to_vec();
    other[255] ^= 1;
    assert_eq!(open(&f, &wrap, &other).unwrap_err(), Error::StaleDeviceKey);
    assert!(open(&f, &wrap, &[0; 31]).is_err(), "un secreto demasiado corto se rechaza");
    let g = Fixture::new();
    drop(g.create());
    assert_eq!(open(&g, &wrap, DEVICE).unwrap_err(), Error::StaleDeviceKey);
}

#[test]
fn every_operation_that_rotates_the_key_revokes_the_device() {
    let rotations: [fn(&mut Session); 3] = [
        |s| drop(s.change_password(&pw(PASSWORD), &pw(OTHER)).unwrap()),
        |s| {
            s.set_recovery(&pw(PASSWORD), true).unwrap();
            s.set_recovery(&pw(PASSWORD), false).unwrap();
        },
        |s| {
            s.set_recovery(&pw(PASSWORD), true).unwrap();
            s.set_recovery(&pw(PASSWORD), true).unwrap();
        },
    ];
    for rotate in rotations {
        let (f, mut s, wrap) = enrolled();
        rotate(&mut s);
        drop(s);
        assert_eq!(open(&f, &wrap, DEVICE).unwrap_err(), Error::StaleDeviceKey);
    }
}

#[test]
fn tampering_with_the_record_is_detected() {
    let (f, s, wrap) = enrolled();
    drop(s);
    let json = serde_json::to_value(&wrap).unwrap();
    for (field, len) in [("vault_id", 16), ("nonce", 24), ("wrapped", 32), ("tag", 16)] {
        for i in 0..len {
            let mut bad = json.clone();
            bad[field][i] = (bad[field][i].as_u64().unwrap() ^ 1).into();
            let bad: DeviceWrap = serde_json::from_value(bad).unwrap();
            assert_eq!(open(&f, &bad, DEVICE).unwrap_err(), Error::StaleDeviceKey, "{field}[{i}]");
        }
    }
}

#[test]
fn each_enrollment_is_different_and_hides_the_key() {
    let (f, s, first) = enrolled();
    let second = s.wrap_for_device(&pw(PASSWORD), DEVICE).unwrap();
    assert_ne!(first, second);
    drop(s);
    assert!(open(&f, &first, DEVICE).is_ok() && open(&f, &second, DEVICE).is_ok());
    let (region, _, _) = crate::vault::open_bytes(f.bytes(), crate::format::SlotType::Password, PASSWORD.as_bytes())
        .map(|(_, dek, p)| (*dek.bytes(), p, ()))
        .unwrap();
    let json = serde_json::to_string(&first).unwrap();
    let dek = serde_json::to_string(&region).unwrap();
    assert!(!json.contains(dek.trim_matches(['[', ']'])), "la DEK no aparece en claro");
}

/// Un archivo danado no se abre tampoco por esta via.
#[test]
fn a_damaged_vault_is_refused() {
    let (f, s, wrap) = enrolled();
    drop(s);
    let mut bytes = f.bytes();
    bytes[5000] ^= 1;
    std::fs::write(&f.path, bytes).unwrap();
    assert_eq!(open(&f, &wrap, DEVICE).unwrap_err(), Error::StaleDeviceKey);
}
