use super::{Format, Import, field, set_totp};
use crate::model::{Entry, MAX_HISTORY, OldPassword};
use crate::{Error, Result, Secret};
use serde::Deserialize;

#[derive(Deserialize)]
struct Export {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<Folder>,
    items: Option<Vec<Item>>,
}

#[derive(Deserialize)]
struct Folder {
    id: Option<String>,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    r#type: u8,
    name: Option<String>,
    notes: Option<Secret>,
    #[serde(default)]
    favorite: bool,
    folder_id: Option<String>,
    login: Option<Login>,
    fields: Option<Vec<Field>>,
    password_history: Option<Vec<Old>>,
}

#[derive(Deserialize)]
struct Login {
    username: Option<String>,
    password: Option<Secret>,
    totp: Option<Secret>,
    uris: Option<Vec<Uri>>,
}

#[derive(Deserialize)]
struct Uri {
    uri: Option<String>,
}

#[derive(Deserialize)]
struct Field {
    name: Option<String>,
    value: Option<Secret>,
    r#type: u8,
}

#[derive(Deserialize)]
struct Old {
    password: Secret,
}

pub(super) fn parse(data: &[u8]) -> Result<Import> {
    let export: Export = serde_json::from_slice(data).map_err(|_| Error::UnknownImportFormat)?;
    if export.encrypted {
        return Err(Error::EncryptedImport);
    }
    let items = export.items.ok_or(Error::UnknownImportFormat)?;
    let mut out = Import { format: Format::BitwardenJson, entries: Vec::new(), skipped: 0, invalid_totp: 0 };
    for item in items {
        // 1 = inicio de sesion, 2 = nota segura.
        if !matches!(item.r#type, 1 | 2) {
            out.skipped += 1;
            continue;
        }
        let mut entry = Entry::imported(&item.name.unwrap_or_default());
        entry.notes = item.notes.unwrap_or_default();
        entry.favorite = item.favorite;
        let folder = export.folders.iter().find(|f| f.id.is_some() && f.id == item.folder_id);
        entry.category = folder.map(|f| f.name.clone()).unwrap_or_default();
        if let Some(login) = item.login {
            entry.username = login.username.unwrap_or_default();
            entry.password = login.password.unwrap_or_default();
            entry.urls = login.uris.unwrap_or_default().into_iter().filter_map(|u| u.uri).collect();
            if let Some(totp) = login.totp {
                set_totp(&mut entry, totp.expose(), &mut out.invalid_totp)?;
            }
        }
        for f in item.fields.unwrap_or_default() {
            let value = f.value.unwrap_or_default();
            entry.custom.push(field(&f.name.unwrap_or_default(), value.expose(), f.r#type == 1)?);
        }
        // Las fechas originales no se conservan: se marcan como desconocidas (0).
        entry.history = item
            .password_history
            .unwrap_or_default()
            .into_iter()
            .take(MAX_HISTORY)
            .map(|o| OldPassword { password: o.password, replaced_at: 0 })
            .collect();
        out.entries.push(entry);
    }
    Ok(out)
}
