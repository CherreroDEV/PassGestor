//! Trae al frente el dialogo de Windows Hello. Lo muestra otro proceso de Windows
//! que, en aplicaciones de escritorio, no puede ponerse delante por si mismo y
//! queda tapado por las demas ventanas.
use crate::wide;
use std::ptr::{null, null_mut};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::Duration;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    ASFW_ANY, AllowSetForegroundWindow, BringWindowToTop, FindWindowW, GetForegroundWindow, GetWindowThreadProcessId,
    IsWindowVisible, SetForegroundWindow,
};

/// Clase de la ventana con la que Windows pide la huella, la cara o el PIN.
pub(crate) const DIALOG_CLASS: &str = "Credential Dialog Xaml Host";

/// Mientras vive, vigila la aparicion del dialogo y le da el foco una sola vez:
/// si despues el usuario cambia de ventana, no se la quita.
pub(crate) struct BringDialogToFront {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl BringDialogToFront {
    pub fn start() -> Self {
        // Tras el clic del usuario, este proceso puede ceder el primer plano a otro.
        // SAFETY: llamada sin punteros; si no se permite, falla sin efecto.
        unsafe { AllowSetForegroundWindow(ASFW_ANY) };
        let (stop, stopped) = channel();
        let thread = std::thread::Builder::new().name("hello-focus".into()).spawn(move || {
            while stopped.recv_timeout(Duration::from_millis(50)) == Err(RecvTimeoutError::Timeout) {
                if let Some(dialog) = find_dialog()
                    && give_focus(dialog)
                {
                    return;
                }
            }
        });
        Self { stop: Some(stop), thread: thread.ok() }
    }
}

impl Drop for BringDialogToFront {
    fn drop(&mut self) {
        // Cerrar el canal despierta al hilo.
        drop(self.stop.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

pub(crate) fn find_dialog() -> Option<HWND> {
    // SAFETY: cadena terminada en cero y viva durante la llamada; la ventana solo se consulta.
    unsafe {
        let window = FindWindowW(wide(DIALOG_CLASS).as_ptr(), null());
        (!window.is_null() && IsWindowVisible(window) != 0).then_some(window)
    }
}

fn give_focus(window: HWND) -> bool {
    // SAFETY: las funciones aceptan ventanas que ya no existan y fallan sin efecto. La union
    // de colas de entrada se deshace siempre antes de salir.
    unsafe {
        if GetForegroundWindow() == window {
            return true;
        }
        SetForegroundWindow(window);
        if GetForegroundWindow() == window {
            return true;
        }
        // Windows puede negarlo si el clic lo recibio otro hilo (el de WebView2):
        // compartir un instante la cola de la ventana activa lo permite.
        let active = GetWindowThreadProcessId(GetForegroundWindow(), null_mut());
        let own = GetCurrentThreadId();
        let attached = active != 0 && active != own && AttachThreadInput(own, active, 1) != 0;
        BringWindowToTop(window);
        SetForegroundWindow(window);
        if attached {
            AttachThreadInput(own, active, 0);
        }
        GetForegroundWindow() == window
    }
}
