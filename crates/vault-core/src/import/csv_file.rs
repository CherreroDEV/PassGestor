use super::{Format, Import, field, imported_login, into_note, set_totp};
use crate::model::{Entry, EntryData};
use crate::{Error, Result, Secret};

/// Campos reconocidos y los nombres de columna que los identifican.
#[derive(Clone, Copy, PartialEq)]
enum Column {
    Title,
    Username,
    Password,
    Url,
    Notes,
    Category,
    Totp,
    Favorite,
    Kind,
    Fields,
    /// Metadatos del gestor de origen sin valor para el usuario.
    Ignored,
    /// Se conserva como campo personalizado.
    Other,
}

fn column(name: &str) -> Column {
    match name.trim().to_lowercase().as_str() {
        "title" | "name" | "account" => Column::Title,
        "username" | "user name" | "login name" | "login_username" => Column::Username,
        "password" | "login_password" => Column::Password,
        "url" | "web site" | "login_uri" => Column::Url,
        "notes" | "comments" => Column::Notes,
        "group" | "folder" => Column::Category,
        "totp" | "login_totp" => Column::Totp,
        "favorite" => Column::Favorite,
        "type" => Column::Kind,
        "fields" => Column::Fields,
        "icon" | "last modified" | "created" | "reprompt" => Column::Ignored,
        _ => Column::Other,
    }
}

pub(super) fn parse(data: &[u8]) -> Result<Import> {
    let bad = |_| Error::UnknownImportFormat;
    let mut reader = csv::ReaderBuilder::new().flexible(false).from_reader(data);
    let headers = reader.headers().map_err(bad)?.clone();
    let columns: Vec<Column> = headers.iter().map(column).collect();
    if !columns.contains(&Column::Title) || !columns.contains(&Column::Password) {
        return Err(Error::UnknownImportFormat);
    }
    let bitwarden = headers.iter().any(|h| h == "login_password");
    let format = if bitwarden { Format::BitwardenCsv } else { Format::KeePassCsv };
    let mut out = Import { format, entries: Vec::new(), skipped: 0, invalid_totp: 0 };

    for record in reader.records() {
        let record = record.map_err(bad)?;
        let mut entry = Entry::default();
        let mut login = imported_login();
        let (mut skip, mut note) = (false, false);
        for ((value, kind), name) in record.iter().zip(&columns).zip(&headers) {
            if value.is_empty() {
                continue;
            }
            match kind {
                Column::Title => value.clone_into(&mut entry.title),
                Column::Username => value.clone_into(&mut login.username),
                Column::Password => login.password = Secret::new(value),
                Column::Url if bitwarden => login.urls = value.split(',').map(str::to_owned).collect(),
                Column::Url => login.urls = vec![value.to_owned()],
                Column::Notes => entry.notes = Secret::new(value),
                Column::Category => value.clone_into(&mut entry.category),
                Column::Totp => set_totp(&mut login, &mut entry.custom, value, &mut out.invalid_totp)?,
                Column::Favorite => entry.favorite = value == "1",
                Column::Kind if bitwarden => {
                    note = value == "note";
                    skip = !note && value != "login";
                }
                Column::Fields if bitwarden => {
                    // "nombre: valor" por linea; el CSV no indica cuales eran ocultos.
                    for line in value.lines() {
                        let (label, text) = line.split_once(": ").unwrap_or(("", line));
                        entry.custom.push(field(label, text, true)?);
                    }
                }
                Column::Ignored => {}
                Column::Kind | Column::Fields | Column::Other => entry.custom.push(field(name, value, true)?),
            }
        }
        if skip {
            out.skipped += 1;
        } else {
            if note {
                into_note(&mut entry);
            } else {
                entry.data = EntryData::Login(login);
            }
            out.entries.push(entry);
        }
    }
    Ok(out)
}
