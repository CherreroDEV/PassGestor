use super::Reply;
use crate::lifecycle::{self, Reason};
use crate::settings::{self, Theme};
use crate::state::{App, lock};
use crate::{dialogs, dto::Failure, tray};
use secrecy::SecretString;
use serde::Serialize;
use std::path::Path;
use tauri::{AppHandle, State, WebviewWindow};
use vault_core::model::Security;
use vault_core::storage::{VaultFs, list_backups};
use vault_core::{KdfParams, RecoveryKey, Secret, Session, restore_backup};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    open: bool,
    vault_name: Option<String>,
    has_recovery: bool,
    lock_reason: Option<Reason>,
    portable: bool,
    theme: Theme,
    tray: bool,
    version: &'static str,
}

#[derive(Serialize)]
pub struct VaultRef {
    r#ref: String,
    name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewKey {
    recovery_key: Option<Secret>,
    /// Windows Hello estaba activo y ha dejado de servir: la clave ha rotado.
    hello_revoked: bool,
}

#[derive(Serialize)]
pub struct BackupInfo {
    id: u64,
}

fn display_name(path: &Path) -> String {
    path.file_stem().unwrap_or_default().to_string_lossy().into_owned()
}

fn new_key(key: Option<RecoveryKey>, hello_revoked: bool) -> NewKey {
    NewKey { recovery_key: key.map(|k| k.to_text()), hello_revoked }
}

/// Aplica a la ventana los ajustes guardados en la boveda.
pub(super) fn apply_security(window: &WebviewWindow, security: Security) {
    let _ = window.set_content_protected(security.block_capture);
}

#[tauri::command]
pub fn app_status(app: State<'_, App>) -> Status {
    // Una sola toma del cerrojo: dos en la misma expresion se esperarian entre si.
    let (theme, tray) = {
        let store = lock(&app.store);
        (store.theme(), store.tray())
    };
    let vault = app.vault();
    let session = vault.session().ok();
    Status {
        open: session.is_some(),
        vault_name: session.map(|s| s.payload().name.clone()),
        has_recovery: session.is_some_and(Session::has_recovery),
        lock_reason: vault.last_lock,
        portable: settings::portable_folder().is_some(),
        theme,
        tray,
        version: env!("CARGO_PKG_VERSION"),
    }
}

#[tauri::command]
pub fn theme_set(app: State<'_, App>, theme: Theme) {
    lock(&app.store).set_theme(theme);
}

/// Solo se recuerda si el icono se ha podido crear.
#[tauri::command(async)]
pub fn tray_set(handle: AppHandle, app: State<'_, App>, enabled: bool) -> Reply<()> {
    tray::set_enabled(&handle, enabled).map_err(|_| Failure::TRAY)?;
    lock(&app.store).set_tray(enabled);
    Ok(())
}

/// Actividad real del usuario. No desbloquea ni revela nada.
#[tauri::command]
pub fn session_touch(app: State<'_, App>) {
    app.touch();
}

#[tauri::command]
pub fn vault_list_recent(app: State<'_, App>) -> Vec<VaultRef> {
    let store = lock(&app.store);
    store.recent().iter().map(|r| VaultRef { r#ref: r.id.clone(), name: display_name(&r.path) }).collect()
}

#[tauri::command(async)]
pub fn vault_forget_recent(app: State<'_, App>, reference: &str) {
    let vault_id = lock(&app.store).recent().iter().find(|r| r.id == reference).map(|r| r.vault_id);
    if let Some(id) = vault_id {
        app.revoke_hello(id);
    }
    lock(&app.store).forget(reference);
}

#[tauri::command(async)]
pub fn vault_choose_existing(app: State<'_, App>, window: WebviewWindow) -> Reply<Option<VaultRef>> {
    let Some(path) = dialogs::open_file(&window, "Abrir bóveda", "Bóveda de PassGestor", &["vault"]) else {
        return Ok(None);
    };
    app.fs.check_location(&path)?;
    let name = display_name(&path);
    Ok(Some(VaultRef { r#ref: app.remember_choice(path)?, name }))
}

#[tauri::command(async)]
pub fn vault_choose_new(app: State<'_, App>, window: WebviewWindow) -> Reply<Option<VaultRef>> {
    let Some(path) = dialogs::save_vault(&window, "Crear bóveda", "Personal.vault") else { return Ok(None) };
    app.fs.check_location(&path)?;
    if path.exists() {
        return Err(vault_core::Error::AlreadyExists.into());
    }
    let name = display_name(&path);
    Ok(Some(VaultRef { r#ref: app.remember_choice(path)?, name }))
}

#[tauri::command(async)]
pub fn vault_create(
    app: State<'_, App>,
    window: WebviewWindow,
    reference: &str,
    password: SecretString,
    with_recovery: bool,
) -> Reply<NewKey> {
    let path = app.path_of(reference)?;
    let name = display_name(&path);
    let (key, _) =
        app.install(|| Session::create(app.fs.clone(), &path, &name, &password, KdfParams::default(), with_recovery))?;
    apply_security(&window, Security::default());
    Ok(new_key(key, false))
}

#[tauri::command(async)]
pub fn vault_unlock(
    app: State<'_, App>,
    window: WebviewWindow,
    reference: &str,
    password: SecretString,
) -> Reply<bool> {
    let path = app.path_of(reference)?;
    let (security, older) = app.install(|| {
        let s = Session::open(app.fs.clone(), &path, &password)?;
        let security = s.payload().security;
        Ok((s, security))
    })?;
    if let Ok(s) = app.vault().session() {
        lock(&app.hello).password_used(s.vault_id(), super::now());
    }
    apply_security(&window, security);
    Ok(older)
}

#[tauri::command(async)]
pub fn vault_recover(
    app: State<'_, App>,
    window: WebviewWindow,
    reference: &str,
    recovery_key: Secret,
    new_password: SecretString,
) -> Reply<NewKey> {
    let path = app.path_of(reference)?;
    let key = RecoveryKey::parse(recovery_key.expose())?;
    let ((security, next), _) = app.install(|| {
        let (s, next) = Session::recover(app.fs.clone(), &path, &key, &new_password)?;
        let security = s.payload().security;
        Ok((s, (security, next)))
    })?;
    apply_security(&window, security);
    let vault_id = app.vault().session()?.vault_id();
    let revoked = app.revoke_hello(vault_id);
    Ok(new_key(Some(next), revoked))
}

#[tauri::command(async)]
pub fn vault_lock(handle: AppHandle) {
    lifecycle::lock(&handle, Reason::Manual);
}

#[tauri::command(async)]
pub fn vault_change_password(app: State<'_, App>, current: SecretString, next: SecretString) -> Reply<NewKey> {
    let (key, vault_id) =
        app.vault().with_session(|s| s.change_password(&current, &next).map(|key| (key, s.vault_id())))?;
    Ok(new_key(key, app.revoke_hello(vault_id)))
}

#[tauri::command(async)]
pub fn vault_set_recovery(app: State<'_, App>, password: SecretString, enabled: bool) -> Reply<NewKey> {
    let (key, rotated) = app.vault().with_session(|s| {
        // Solo la primera activacion conserva la clave de cifrado.
        let rotated = (!enabled || s.has_recovery()).then(|| s.vault_id());
        s.set_recovery(&password, enabled).map(|key| (key, rotated))
    })?;
    Ok(new_key(key, rotated.is_some_and(|id| app.revoke_hello(id))))
}

#[tauri::command(async)]
pub fn vault_upgrade_kdf(app: State<'_, App>, password: SecretString, memory_mib: u32, passes: u32) -> Reply<()> {
    let m_cost = memory_mib.checked_mul(1024).ok_or(vault_core::Error::InvalidInput("memoria"))?;
    let p_cost = KdfParams::default().p_cost;
    app.vault().with_session(|s| s.upgrade_kdf(&password, KdfParams { m_cost, t_cost: passes, p_cost }))
}

#[tauri::command(async)]
pub fn backup_list(app: State<'_, App>, reference: &str) -> Reply<Vec<BackupInfo>> {
    let path = app.path_of(reference)?;
    app.fs.check_location(&path)?;
    Ok(list_backups(&path).iter().map(|b| BackupInfo { id: b.id }).collect())
}

#[tauri::command(async)]
pub fn backup_restore(app: State<'_, App>, reference: &str, id: u64, password: SecretString) -> Reply<()> {
    if app.vault().is_open() {
        return Err(vault_core::Error::InUse.into());
    }
    Ok(restore_backup(&*app.fs, &app.path_of(reference)?, id, &password)?)
}

#[tauri::command(async)]
pub fn backup_purge(app: State<'_, App>, password: SecretString) -> Reply<usize> {
    app.vault().with_session(|s| s.purge_backups(&password))
}

/// `null` si el usuario cancela el dialogo.
#[tauri::command(async)]
pub fn export_encrypted(
    app: State<'_, App>,
    window: WebviewWindow,
    current: SecretString,
    export_password: SecretString,
) -> Reply<Option<String>> {
    // Antes del dialogo: no hacer elegir un destino si la contrasena es incorrecta.
    app.vault().with_session(|s| s.verify_password(&current))?;
    let Some(path) = dialogs::save_vault(&window, "Exportar copia cifrada", "Exportacion.vault") else {
        return Ok(None);
    };
    app.vault().with_session(|s| s.export(&path, &current, &export_password))?;
    Ok(Some(display_name(&path)))
}

#[tauri::command]
pub fn settings_get(app: State<'_, App>) -> Reply<Security> {
    Ok(app.vault().session()?.payload().security)
}

#[tauri::command(async)]
pub fn settings_update(app: State<'_, App>, window: WebviewWindow, security: Security) -> Result<(), Failure> {
    app.vault().with_session(|s| {
        s.transact(|p| {
            p.security = security;
            Ok(())
        })
    })?;
    apply_security(&window, security);
    Ok(())
}
