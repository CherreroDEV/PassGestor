//! Cuando se bloquea la boveda y que ocurre al hacerlo.
use crate::state::App;
use serde::Serialize;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, WindowEvent};

/// Antelacion del aviso de bloqueo por inactividad.
const WARNING_SECS: u64 = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Manual,
    Idle,
    Minimized,
    Hidden,
    System,
}

/// Bloquea primero en Rust y recarga despues la interfaz, que pierde asi todo su
/// estado aunque su codigo no responda.
pub fn lock(app: &AppHandle, reason: Reason) {
    let was_open = app.state::<App>().lock(reason);
    // Si el equipo se bloquea, tambien se descarta una contrasena a medio escribir.
    if !was_open && reason != Reason::System {
        return;
    }
    let _ = app.emit("session-locked", ());
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.reload();
    }
}

/// Bloquea si la boveda tiene activado hacerlo al minimizar u ocultar. En otro
/// hilo: un guardado en curso no debe congelar la ventana.
pub fn lock_if_configured(app: &AppHandle, reason: Reason) {
    let app = app.clone();
    std::thread::spawn(move || {
        let enabled = app.state::<App>().vault().session().is_ok_and(|s| s.payload().security.lock_on_minimize);
        if enabled {
            lock(&app, reason);
        }
    });
}

pub fn shut_down(app: &AppHandle, reason: Reason) {
    let state = app.state::<App>();
    state.lock(reason);
    state.clipboard.clear(None);
}

pub fn start(app: &AppHandle) -> std::io::Result<()> {
    let handle = app.clone();
    std::thread::Builder::new().name("autolock".into()).spawn(move || watch_idle(&handle))?;

    #[cfg(windows)]
    {
        use os_guard::session_events::{SystemEvent, watch};
        let handle = app.clone();
        watch(move |event| match event {
            SystemEvent::SessionLocked | SystemEvent::Suspending => lock(&handle, Reason::System),
            SystemEvent::SessionEnding => shut_down(&handle, Reason::System),
        })?;
    }

    if let Some(window) = app.get_webview_window("main") {
        let handle = app.clone();
        window.clone().on_window_event(move |event| match event {
            WindowEvent::Resized(_) if window.is_minimized().unwrap_or(false) => {
                lock_if_configured(&handle, Reason::Minimized);
            }
            WindowEvent::CloseRequested { api, .. } if crate::tray::hide_instead_of_closing(&handle) => {
                api.prevent_close();
            }
            _ => {}
        });
    }
    Ok(())
}

fn watch_idle(app: &AppHandle) {
    let mut warned = false;
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let state = app.state::<App>();
        let limit = match state.vault().session() {
            Ok(s) => u64::from(s.payload().security.autolock_secs),
            Err(_) => continue,
        };
        let idle = state.idle_secs();
        if idle >= limit {
            lock(app, Reason::Idle);
            warned = false;
        } else if idle + WARNING_SECS >= limit {
            if !warned {
                let _ = app.emit("lock-warning", limit - idle);
            }
            warned = true;
        } else {
            warned = false;
        }
    }
}
