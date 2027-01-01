use super::{Format, Import, field, imported_login, into_note, set_totp};
use crate::model::{Entry, EntryData, MAX_HISTORY, OldPassword, SecureNote};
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
    ssh_key: Option<SshKey>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SshKey {
    private_key: Secret,
    public_key: Option<String>,
    key_fingerprint: Option<String>,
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
        // 1 = inicio de sesion, 2 = nota segura, 5 = clave SSH.
        if !matches!(item.r#type, 1 | 2 | 5) {
            out.skipped += 1;
            continue;
        }
        let mut entry = Entry::default();
        item.name.unwrap_or_default().clone_into(&mut entry.title);
        entry.notes = item.notes.unwrap_or_default();
        entry.favorite = item.favorite;
        let folder = export.folders.iter().find(|f| f.id.is_some() && f.id == item.folder_id);
        entry.category = folder.map(|f| f.name.clone()).unwrap_or_default();
        match item.r#type {
            1 => {
                let mut login = imported_login();
                if let Some(source) = item.login {
                    login.username = source.username.unwrap_or_default();
                    login.password = source.password.unwrap_or_default();
                    login.urls = source.uris.unwrap_or_default().into_iter().filter_map(|u| u.uri).collect();
                    if let Some(totp) = source.totp {
                        set_totp(&mut login, &mut entry.custom, totp.expose(), &mut out.invalid_totp)?;
                    }
                }
                // Las fechas originales no se conservan: se marcan como desconocidas (0).
                let old = item.password_history.unwrap_or_default().into_iter().take(MAX_HISTORY);
                login.history = old.map(|o| OldPassword { password: o.password, replaced_at: 0 }).collect();
                entry.data = EntryData::Login(login);
            }
            5 => {
                let key = item.ssh_key.ok_or(Error::UnknownImportFormat)?;
                entry.data = EntryData::SecureNote(SecureNote { content: key.private_key });
                for (label, value) in [("Clave pública", key.public_key), ("Huella", key.key_fingerprint)] {
                    if let Some(value) = value {
                        entry.custom.push(field(label, &value, false)?);
                    }
                }
            }
            _ => into_note(&mut entry),
        }
        for f in item.fields.unwrap_or_default() {
            let value = f.value.unwrap_or_default();
            entry.custom.push(field(&f.name.unwrap_or_default(), value.expose(), f.r#type == 1)?);
        }
        out.entries.push(entry);
    }
    Ok(out)
}
