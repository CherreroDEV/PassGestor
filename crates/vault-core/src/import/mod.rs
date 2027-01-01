//! Importacion desde exportaciones sin cifrar de KeePass, KeePassXC y Bitwarden.
mod bitwarden;
mod csv_file;

use crate::model::{CustomField, Entry, EntryData, Id, Login, PasswordOrigin, SecureNote, TotpConfig};
use crate::{Error, Result};
use serde::Serialize;

const MAX_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Format {
    BitwardenJson,
    BitwardenCsv,
    KeePassCsv,
}

/// Resultado pendiente de confirmar. Los avisos cuentan datos que no se importan:
/// nada se descarta en silencio.
#[derive(Debug)]
pub struct Import {
    pub format: Format,
    pub entries: Vec<Entry>,
    /// Elementos sin equivalente (tarjetas, identidades).
    pub skipped: usize,
    /// Codigos TOTP no reconocidos, conservados como campo oculto.
    pub invalid_totp: usize,
}

pub fn parse(data: &[u8]) -> Result<Import> {
    if data.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    let import = match data.iter().find(|b| !b.is_ascii_whitespace()) {
        Some(b'{') => bitwarden::parse(data)?,
        Some(_) => csv_file::parse(data)?,
        None => return Err(Error::UnknownImportFormat),
    };
    Ok(import)
}

/// Asigna el TOTP o, si no se entiende, lo conserva como campo oculto.
fn set_totp(login: &mut Login, custom: &mut Vec<CustomField>, text: &str, invalid: &mut usize) -> Result<()> {
    if text.trim().is_empty() {
        return Ok(());
    }
    match TotpConfig::parse(text) {
        Ok(config) => login.totp = Some(config),
        Err(_) => {
            *invalid += 1;
            custom.push(field("TOTP", text, true)?);
        }
    }
    Ok(())
}

fn imported_login() -> Login {
    let mut login = Login::default();
    login.password_origin = PasswordOrigin::Imported;
    login
}

/// Una nota segura guarda su texto como contenido principal, no como anotacion.
fn into_note(entry: &mut Entry) {
    let content = std::mem::take(&mut entry.notes);
    entry.data = EntryData::SecureNote(SecureNote { content });
}

fn field(label: &str, value: &str, hidden: bool) -> Result<CustomField> {
    Ok(CustomField { id: Id::random()?, label: label.to_owned(), value: crate::Secret::new(value), hidden })
}
