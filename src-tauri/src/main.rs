#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod clipboard;
mod commands;
mod dialogs;
mod dto;
mod hello;
mod lifecycle;
mod settings;
mod state;
mod tray;
mod window;

use commands::*;
use lifecycle::Reason;
use tauri::{Manager, RunEvent};

fn main() {
    #[cfg(windows)]
    {
        os_guard::harden();
        #[cfg(not(feature = "e2e"))]
        // SAFETY: primera instruccion del programa; aun no hay mas hilos.
        unsafe {
            os_guard::clear_webview_overrides();
        }
    }

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| tray::show_window(app)))
        .invoke_handler(tauri::generate_handler![
            app_status,
            theme_set,
            tray_set,
            session_touch,
            vault_list_recent,
            vault_forget_recent,
            vault_choose_existing,
            vault_choose_new,
            vault_create,
            vault_unlock,
            vault_recover,
            vault_lock,
            vault_change_password,
            vault_set_recovery,
            vault_upgrade_kdf,
            hello_status,
            hello_enable,
            hello_disable,
            hello_set_days,
            hello_unlock,
            backup_list,
            backup_restore,
            backup_purge,
            entry_query,
            entry_get,
            entry_reveal,
            entry_save,
            entry_delete,
            vault_overview,
            group_save,
            group_delete,
            group_reorder,
            entry_set_groups,
            totp_code,
            clipboard_copy,
            clipboard_copy_text,
            generate_password,
            generate_passphrase,
            password_strength,
            health_report,
            import_open,
            import_commit,
            import_cancel,
            export_encrypted,
            settings_get,
            settings_update,
        ])
        .setup(|app| {
            let folder = settings::data_folder()?;
            app.manage(state::App::new(settings::Store::load(&folder), hello::Devices::load(&folder)));
            window::create(app.handle(), &folder)?;
            lifecycle::start(app.handle())?;
            // Sin icono, la aplicacion funciona igual: cerrar la ventana vuelve a salir.
            if state::lock(&app.state::<state::App>().store).tray() {
                let _ = tray::create(app.handle());
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("no se pudo iniciar la aplicacion");

    app.run(|app, event| {
        if let RunEvent::Exit = event {
            lifecycle::shut_down(app, Reason::Manual);
        }
    });
}

#[cfg(test)]
mod tests {
    include!("command_list.rs");

    /// Lista, registro y permisos describen exactamente la misma superficie.
    #[test]
    fn ipc_surface_is_consistent() {
        let source = include_str!("main.rs");
        let start = source.find("generate_handler![").unwrap_or_default();
        let block = &source[start + 18..start + source[start..].find(']').unwrap_or_default()];
        let registered: Vec<&str> = block.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        assert_eq!(registered, COMMANDS);

        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/main.json")).expect("json");
        let granted: Vec<String> = capability["permissions"]
            .as_array()
            .expect("lista")
            .iter()
            .map(|p| p.as_str().unwrap_or("").into())
            .collect();
        let mut expected = vec!["core:event:allow-listen".to_owned(), "core:event:allow-unlisten".to_owned()];
        expected.extend(COMMANDS.iter().map(|c| format!("allow-{}", c.replace('_', "-"))));
        assert_eq!(granted, expected);
        assert_eq!(capability["windows"], serde_json::json!(["main"]));
    }

    #[test]
    fn webview_configuration_is_hardened() {
        let c: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).expect("json");
        let csp = c["app"]["security"]["csp"].as_str().unwrap_or("");
        for rule in ["default-src 'none'", "connect-src 'none'", "object-src 'none'", "form-action 'none'"] {
            assert!(csp.contains(rule), "{rule}");
        }
        assert!(!csp.contains("unsafe") && !csp.contains("http"));
        let w = &c["app"]["windows"][0];
        for (key, value) in [
            ("incognito", true),
            ("contentProtected", true),
            ("devtools", false),
            ("generalAutofillEnabled", false),
            ("browserAcceleratorKeys", false),
            ("browserExtensionsEnabled", false),
        ] {
            assert_eq!(w[key], value, "{key}");
        }
        assert_eq!(c["app"]["security"]["freezePrototype"], true);
    }
}
