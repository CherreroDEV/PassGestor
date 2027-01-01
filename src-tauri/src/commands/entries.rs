use super::{Reply, now};
use crate::clipboard;
use crate::dto::{Detail, Failure, Field, Patch};
use crate::state::App;
use serde::Serialize;
use tauri::{AppHandle, State};
use vault_core::Secret;
use vault_core::health::{self, Report};
use vault_core::model::{EntryData, GroupColor, Id, PasswordOrigin, Security, TotpConfig};
use vault_core::search::{self, Filter, Overview, Summary};

#[derive(Serialize)]
pub struct Code {
    code: Secret,
    remaining: u32,
    period: u32,
}

#[tauri::command]
pub fn entry_query(app: State<'_, App>, text: &str, filter: Filter) -> Reply<Vec<Summary>> {
    Ok(search::query(app.vault().session()?.payload(), text, &filter))
}

#[tauri::command]
pub fn entry_get(app: State<'_, App>, id: &str) -> Reply<Detail> {
    Ok(app.vault().session()?.payload().entry(Id::parse(id)?)?.into())
}

#[tauri::command]
pub fn entry_reveal(app: State<'_, App>, id: &str, field: Field) -> Reply<Secret> {
    field.read(app.vault().session()?.payload().entry(Id::parse(id)?)?)
}

#[tauri::command(async)]
pub fn entry_save(app: State<'_, App>, id: Option<String>, patch: Patch) -> Reply<Id> {
    let id = id.map(|i| Id::parse(&i)).transpose()?;
    let mut vault = app.vault();
    let origin = patch.new_password().map_or(PasswordOrigin::Manual, |p| vault.origin_of(p));
    vault.with_session(|s| {
        s.transact(|payload| {
            let Some(id) = id else {
                let mut entry = patch.blank();
                patch.apply(&mut entry, origin)?;
                return payload.add(entry, now());
            };
            let mut applied = Ok(());
            payload.update(id, now(), |e| applied = patch.apply(e, origin))?;
            applied.map(|()| id)
        })
    })
}

#[tauri::command(async)]
pub fn entry_delete(app: State<'_, App>, id: &str) -> Reply<()> {
    let id = Id::parse(id)?;
    app.vault().with_session(|s| s.transact(|p| p.remove(id)))
}

#[tauri::command]
pub fn vault_overview(app: State<'_, App>) -> Reply<Overview> {
    Ok(search::overview(app.vault().session()?.payload()))
}

/// Crea un grupo, o modifica el existente si se indica `id`.
#[tauri::command(async)]
pub fn group_save(app: State<'_, App>, id: Option<Id>, name: &str, description: &str, color: GroupColor) -> Reply<Id> {
    app.vault().with_session(|s| {
        s.transact(|p| match id {
            Some(id) => p.update_group(id, name, description, color).map(|()| id),
            None => p.add_group(name, description, color),
        })
    })
}

/// Nunca elimina entradas: solo su pertenencia al grupo.
#[tauri::command(async)]
pub fn group_delete(app: State<'_, App>, id: Id) -> Reply<()> {
    app.vault().with_session(|s| s.transact(|p| p.remove_group(id)))
}

#[tauri::command(async)]
pub fn group_reorder(app: State<'_, App>, order: Vec<Id>) -> Reply<()> {
    app.vault().with_session(|s| s.transact(|p| p.reorder_groups(&order)))
}

#[tauri::command(async)]
pub fn entry_set_groups(app: State<'_, App>, id: Id, groups: Vec<Id>) -> Reply<()> {
    app.vault().with_session(|s| s.transact(|p| p.set_entry_groups(id, groups)))
}

fn totp_of(app: &App, id: &str) -> Reply<Code> {
    let vault = app.vault();
    let entry = vault.session()?.payload().entry(Id::parse(id)?)?;
    let config: Option<&TotpConfig> = if let EntryData::Login(l) = &entry.data { l.totp.as_ref() } else { None };
    let c = config.ok_or(vault_core::Error::NotFound)?.code_at(now())?;
    Ok(Code { code: c.code, remaining: c.remaining, period: c.period })
}

#[tauri::command]
pub fn totp_code(app: State<'_, App>, id: &str) -> Reply<Code> {
    totp_of(&app, id)
}

/// Copia sin que el secreto pase por la interfaz. `field: null` copia el codigo TOTP.
#[tauri::command(async)]
pub fn clipboard_copy(handle: AppHandle, app: State<'_, App>, id: &str, field: Option<Field>) -> Reply<u32> {
    let text = match field {
        Some(f) => f.read(app.vault().session()?.payload().entry(Id::parse(id)?)?)?,
        None => totp_of(&app, id)?.code,
    };
    if text.is_empty() {
        return Err(vault_core::Error::NotFound.into());
    }
    put(&handle, &app, &text)
}

/// Para textos que la interfaz ya muestra: generador y clave de recuperacion.
#[tauri::command(async)]
pub fn clipboard_copy_text(handle: AppHandle, app: State<'_, App>, text: Secret) -> Reply<u32> {
    put(&handle, &app, &text)
}

fn put(handle: &AppHandle, app: &App, text: &Secret) -> Reply<u32> {
    let seconds = app.vault().session().map_or(Security::default(), |s| s.payload().security).clipboard_secs;
    clipboard::copy(handle, text.expose(), seconds).map_err(|_| Failure::CLIPBOARD)?;
    Ok(seconds)
}

#[tauri::command(async)]
pub fn health_report(app: State<'_, App>, max_age_days: u32) -> Reply<Report> {
    Ok(health::audit(app.vault().session()?.payload(), now(), max_age_days))
}
