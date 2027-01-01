/// Endurece el proceso. Debe llamarse al principio de `main`.
///
/// - Las DLL cargadas en ejecucion se buscan solo en System32, no en la carpeta
///   del ejecutable: una version portable suele vivir en Descargas.
/// - Los informes de error de Windows no incluyen el heap.
///
/// Devuelve `false` si alguna medida no se pudo aplicar.
pub fn harden() -> bool {
    use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
    use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
    // SAFETY: ambas funciones solo reciben constantes y afectan a la configuracion del proceso.
    unsafe {
        let dll = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0;
        let wer = WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) >= 0;
        dll && wer
    }
}

/// Elimina las variables de entorno con las que otro programa podria anadir
/// argumentos a WebView2 (por ejemplo, depuracion remota) o cambiar su carpeta.
///
/// # Safety
/// Debe llamarse antes de crear ningun hilo.
pub unsafe fn clear_webview_overrides() {
    for name in [
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
        "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
        "WEBVIEW2_USER_DATA_FOLDER",
        "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER",
        "WEBVIEW2_WAIT_FOR_SCRIPT_DEBUGGER",
        "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
    ] {
        // SAFETY: el llamante garantiza que no hay otros hilos.
        unsafe { std::env::remove_var(name) };
    }
}
