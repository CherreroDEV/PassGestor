//! Aviso de bloqueo de Windows, suspension y cierre de sesion.
use crate::wide;
use std::io;
use std::ptr::null_mut;
use std::sync::mpsc;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::Power::RegisterSuspendResumeNotification;
use windows_sys::Win32::System::RemoteDesktop::{NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DEVICE_NOTIFY_WINDOW_HANDLE, DefWindowProcW, DispatchMessageW, GWLP_USERDATA, GetMessageW,
    GetWindowLongPtrW, MSG, RegisterClassW, SetWindowLongPtrW, WNDCLASSW,
};

const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_POWERBROADCAST: u32 = 0x0218;
const WM_WTSSESSION_CHANGE: u32 = 0x02B1;
const PBT_APMSUSPEND: usize = 4;
const WTS_CONSOLE_DISCONNECT: usize = 2;
const WTS_REMOTE_DISCONNECT: usize = 4;
const WTS_SESSION_LOCK: usize = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemEvent {
    SessionLocked,
    Suspending,
    SessionEnding,
}

type Callback = Box<dyn Fn(SystemEvent) + Send>;

/// Ventana oculta que recibe los avisos; vive tanto como el proceso.
#[derive(Debug)]
pub struct Watcher {
    /// Identificador de la ventana, para pruebas.
    pub window: isize,
}

/// Empieza a vigilar en un hilo propio. El aviso se atiende de forma sincrona:
/// Windows espera a que termine antes de suspender.
pub fn watch(callback: impl Fn(SystemEvent) + Send + 'static) -> io::Result<Watcher> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new().name("session-events".into()).spawn(move || run(Box::new(callback), &tx))?;
    rx.recv().map_err(io::Error::other)?.map(|window| Watcher { window })
}

fn run(callback: Callback, ready: &mpsc::Sender<io::Result<isize>>) {
    let window = match create(callback) {
        Ok(w) => w,
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    let _ = ready.send(Ok(window as isize));
    let mut message = MSG::default();
    // SAFETY: bucle de mensajes estandar sobre una estructura local valida.
    while unsafe { GetMessageW(&raw mut message, null_mut(), 0, 0) } > 0 {
        // SAFETY: mensaje recien obtenido por este hilo.
        unsafe { DispatchMessageW(&raw const message) };
    }
}

fn create(callback: Callback) -> io::Result<HWND> {
    let name = wide("PassGestorSessionEvents");
    let class = WNDCLASSW { lpfnWndProc: Some(procedure), lpszClassName: name.as_ptr(), ..Default::default() };
    // SAFETY: `name` vive durante ambas llamadas. La ventana es de nivel superior (sin mostrar)
    // porque las de solo mensajes no reciben difusiones. El callback se cede a la ventana, que
    // vive hasta el final del proceso, y solo se usa desde este hilo.
    unsafe {
        RegisterClassW(&raw const class);
        let window = CreateWindowExW(
            0,
            name.as_ptr(),
            name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
        );
        if window.is_null() {
            return Err(io::Error::last_os_error());
        }
        SetWindowLongPtrW(window, GWLP_USERDATA, Box::into_raw(Box::new(callback)) as isize);
        if WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) == 0 {
            return Err(io::Error::last_os_error());
        }
        // Necesario en equipos con espera moderna (S0), que no difunden el aviso clasico.
        RegisterSuspendResumeNotification(window.cast(), DEVICE_NOTIFY_WINDOW_HANDLE);
        Ok(window)
    }
}

fn classify(message: u32, wparam: usize) -> Option<SystemEvent> {
    match (message, wparam) {
        (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK | WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT) => {
            Some(SystemEvent::SessionLocked)
        }
        (WM_POWERBROADCAST, PBT_APMSUSPEND) => Some(SystemEvent::Suspending),
        (WM_QUERYENDSESSION, _) => Some(SystemEvent::SessionEnding),
        _ => None,
    }
}

unsafe extern "system" fn procedure(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if let Some(event) = classify(message, wparam) {
        // SAFETY: GWLP_USERDATA es cero hasta `create`, que guarda un `Box<Callback>` que nunca se libera.
        let callback = unsafe { (GetWindowLongPtrW(window, GWLP_USERDATA) as *const Callback).as_ref() };
        if let Some(callback) = callback {
            // Un panico no puede cruzar la frontera con Windows.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| callback(event)));
        }
        return 1;
    }
    // SAFETY: se reenvian sin cambios los parametros recibidos.
    unsafe { DefWindowProcW(window, message, wparam, lparam) }
}
