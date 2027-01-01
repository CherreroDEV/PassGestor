#![cfg(windows)]
#![allow(clippy::unwrap_used)]
use os_guard::{LockedRegion, NativeFs};
use secrecy::SecretString;
use std::path::Path;
use std::sync::Arc;
use vault_core::storage::VaultFs;
use vault_core::{Error, KdfParams, Session};

/// Ciclo completo con el disco de produccion y los parametros reales.
#[test]
fn full_cycle_on_native_fs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mi bóveda ñ.vault");
    let password = SecretString::from("caballo-correcto-grapa-bateria");
    let (mut s, _) = Session::create(Arc::new(NativeFs), &path, "x", &password, KdfParams::default(), false).unwrap();
    assert!(LockedRegion::new(s.key_region()).is_some(), "la DEK debe poder fijarse en RAM");
    s.transact(|p| {
        "renombrada".clone_into(&mut p.name);
        Ok(())
    })
    .unwrap();
    drop(s);
    let s = Session::open(Arc::new(NativeFs), &path, &password).unwrap();
    assert_eq!(s.payload().name, "renombrada");
}

#[test]
fn replace_overwrites_and_reports_errors() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    std::fs::write(&a, b"nuevo").unwrap();
    std::fs::write(&b, b"viejo").unwrap();
    NativeFs.replace(&a, &b).unwrap();
    assert_eq!(std::fs::read(&b).unwrap(), b"nuevo");
    assert!(!a.exists());
    assert!(NativeFs.replace(&a, &b).is_err());
    assert_eq!(std::fs::read(&b).unwrap(), b"nuevo");
}

#[test]
fn locations() {
    assert_eq!(NativeFs.check_location(Path::new(r"\\servidor\x\y.vault")), Err(Error::NetworkLocation));
    assert_eq!(NativeFs.check_location(&std::env::temp_dir()), Ok(()));
    assert_eq!(NativeFs.check_location(Path::new("relativa.vault")), Ok(()));
}

#[test]
fn locking_an_invalid_region_fails_cleanly() {
    assert!(LockedRegion::new((std::ptr::null(), 32)).is_none());
}

#[test]
fn system_events_are_delivered_synchronously() {
    use os_guard::session_events::{SystemEvent, watch};
    use std::sync::Mutex;
    use windows_sys::Win32::UI::WindowsAndMessaging::SendMessageW;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    let watcher = watch(move |e| sink.lock().unwrap().push(e)).unwrap();
    // (mensaje, wParam): bloqueo, desbloqueo, suspension, reanudacion y fin de sesion.
    for (message, wparam) in [(0x02B1, 7), (0x02B1, 8), (0x0218, 4), (0x0218, 7), (0x0011, 0)] {
        // SAFETY: ventana valida; los mensajes no llevan punteros.
        unsafe { SendMessageW(watcher.window as _, message, wparam, 0) };
    }
    assert_eq!(
        *seen.lock().unwrap(),
        [SystemEvent::SessionLocked, SystemEvent::Suspending, SystemEvent::SessionEnding]
    );
}
