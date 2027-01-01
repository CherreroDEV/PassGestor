//! Portapapeles real de Windows en una estacion de ventanas propia: cada una
//! tiene su portapapeles, asi que la prueba no toca el del usuario. El cambio
//! afecta a todo el proceso; por eso este archivo contiene un solo test.
#![cfg(windows)]
#![allow(clippy::unwrap_used)]
use os_guard::clipboard::{EXCLUSION_FORMATS, clear_if_unchanged, copy_secret};
use std::ptr::{null, null_mut};
use windows_sys::Win32::System::DataExchange::{
    CountClipboardFormats, IsClipboardFormatAvailable, RegisterClipboardFormatW,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CreateDesktopW, CreateWindowStationW, SetProcessWindowStation, SetThreadDesktop,
};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn isolate() {
    const WINSTA_ALL_ACCESS: u32 = 0x37F;
    const GENERIC_ALL: u32 = 0x1000_0000;
    // SAFETY: cadenas terminadas en cero; los identificadores viven hasta el final del proceso.
    unsafe {
        let station = CreateWindowStationW(null(), 0, WINSTA_ALL_ACCESS, null());
        assert!(!station.is_null() && SetProcessWindowStation(station) != 0);
        let desktop = CreateDesktopW(wide("prueba").as_ptr(), null(), null_mut(), 0, GENERIC_ALL, null());
        assert!(!desktop.is_null() && SetThreadDesktop(desktop) != 0);
    }
}

fn available(format: u32) -> bool {
    // SAFETY: consulta sin punteros.
    unsafe { IsClipboardFormatAvailable(format) != 0 }
}

#[test]
fn secrets_are_excluded_from_history_and_cleared_only_if_unchanged() {
    const CF_UNICODETEXT: u32 = 13;
    isolate();
    // SAFETY: consulta sin parametros.
    assert_eq!(unsafe { CountClipboardFormats() }, 0, "la estacion nueva empieza vacia");

    let first = copy_secret("sécreto-uno\nlínea 2 \u{1F511}").unwrap();
    assert!(available(CF_UNICODETEXT));
    for name in EXCLUSION_FORMATS {
        // SAFETY: cadena UTF-16 terminada en cero.
        assert!(available(unsafe { RegisterClipboardFormatW(wide(name).as_ptr()) }), "{name}");
    }
    let second = copy_secret("otro").unwrap();
    assert!(!clear_if_unchanged(&first).unwrap(), "no debe borrar lo que no reconoce");
    assert!(available(CF_UNICODETEXT));
    assert!(clear_if_unchanged(&second).unwrap());
    assert!(!available(CF_UNICODETEXT));
    assert!(!clear_if_unchanged(&second).unwrap(), "ya estaba vacio");
    // Vuelve a reconocer un texto con saltos de linea y pares suplentes.
    let third = copy_secret("a\r\nb\u{1F511}").unwrap();
    assert!(clear_if_unchanged(&third).unwrap());
}
