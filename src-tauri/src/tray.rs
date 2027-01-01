//! Icono en el area de notificacion (los "iconos ocultos" de Windows). Solo existe
//! si el usuario lo activa; entonces, cerrar la ventana la oculta en vez de salir.
use crate::lifecycle::{self, Reason};
use crate::state::App;
use std::sync::mpsc;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

const ID: &str = "main";

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    if app.tray_by_id(ID).is_some() {
        return Ok(());
    }
    let open = MenuItem::with_id(app, "open", "Abrir PassGestor", true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", "Bloquear", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Salir", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &lock, &PredefinedMenuItem::separator(app)?, &quit])?;
    let icon = app.default_window_icon().cloned().ok_or(tauri::Error::WindowNotFound)?;
    // El texto no menciona la boveda ni si esta abierta: el area de notificacion es visible.
    TrayIconBuilder::with_id(ID)
        .icon(icon)
        .tooltip("PassGestor")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_window(app),
            // En otro hilo: un guardado en curso no debe congelar el menu.
            "lock" => {
                let app = app.clone();
                std::thread::spawn(move || lifecycle::lock(&app, Reason::Manual));
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_window(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

/// Crea o retira el icono desde cualquier hilo.
pub fn set_enabled(app: &AppHandle, enabled: bool) -> tauri::Result<()> {
    let (done, result) = mpsc::channel();
    let handle = app.clone();
    app.run_on_main_thread(move || {
        let outcome = if enabled {
            create(&handle)
        } else {
            drop(handle.remove_tray_by_id(ID));
            Ok(())
        };
        let _ = done.send(outcome);
    })?;
    result.recv().unwrap_or(Err(tauri::Error::WindowNotFound))
}

/// Muestra la ventana a peticion del usuario. La interfaz lo aprovecha para
/// ofrecer Windows Hello: en este caso si hay alguien delante.
pub fn show_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
        let _ = app.emit("window-opened", ());
    }
}

/// Oculta la ventana al cerrarla. Devuelve `false` si debe cerrarse de verdad: nunca
/// se oculta sin un icono desde el que recuperarla.
pub fn hide_instead_of_closing(app: &AppHandle) -> bool {
    let hidden = app.tray_by_id(ID).is_some() && app.get_webview_window("main").is_some_and(|w| w.hide().is_ok());
    if hidden {
        lifecycle::lock_if_configured(app, Reason::Hidden);
        // Ocultarla es una accion del usuario: el plazo de inactividad empieza ahora.
        app.state::<App>().touch();
    }
    hidden
}
