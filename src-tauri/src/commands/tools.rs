use super::{Reply, now};
use crate::dialogs;
use crate::state::App;
use serde::{Deserialize, Serialize};
use tauri::{State, WebviewWindow};
use vault_core::generator::{self, Generated, Language, PassphraseOptions, PasswordOptions};
use vault_core::import::{self, Format};
use vault_core::storage::VaultFs;
use vault_core::{Error, Secret, strength};
use zeroize::Zeroizing;

const MAX_IMPORT: u64 = 32 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordRequest {
    length: usize,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: String,
    exclude_ambiguous: bool,
    exclude: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PassphraseRequest {
    spanish: bool,
    words: usize,
    separator: char,
    capitalize: bool,
    number: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Made {
    value: Secret,
    entropy_bits: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Estimate {
    score: u8,
    estimated_bits: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Preview {
    format: Format,
    count: usize,
    skipped: usize,
    invalid_totp: usize,
}

fn made(app: &App, g: Generated) -> Made {
    app.vault().remember_generated(g.value.clone(), g.entropy_bits);
    Made { value: g.value, entropy_bits: g.entropy_bits }
}

#[tauri::command]
pub fn generate_password(app: State<'_, App>, options: PasswordRequest) -> Reply<Made> {
    let g = generator::password(&PasswordOptions {
        length: options.length,
        upper: options.upper,
        lower: options.lower,
        digits: options.digits,
        symbols: options.symbols,
        exclude_ambiguous: options.exclude_ambiguous,
        exclude: options.exclude,
        require_each: true,
    })?;
    Ok(made(&app, g))
}

#[tauri::command]
pub fn generate_passphrase(app: State<'_, App>, options: PassphraseRequest) -> Reply<Made> {
    let g = generator::passphrase(&PassphraseOptions {
        language: if options.spanish { Language::Spanish } else { Language::English },
        words: options.words,
        separator: options.separator,
        capitalize: options.capitalize,
        number: options.number,
    })?;
    Ok(made(&app, g))
}

#[tauri::command(async)]
pub fn password_strength(text: Secret) -> Estimate {
    let s = strength::estimate(text.expose());
    Estimate { score: s.score, estimated_bits: s.estimated_bits }
}

#[tauri::command(async)]
pub fn import_open(app: State<'_, App>, window: WebviewWindow) -> Reply<Option<Preview>> {
    app.vault().session()?;
    let Some(path) = dialogs::open_file(&window, "Importar", "Exportación sin cifrar", &["csv", "json"]) else {
        return Ok(None);
    };
    app.fs.check_location(&path)?;
    if std::fs::metadata(&path).map_err(Error::from)?.len() > MAX_IMPORT {
        return Err(Error::TooLarge.into());
    }
    let data = Zeroizing::new(std::fs::read(&path).map_err(Error::from)?);
    let found = import::parse(&data)?;
    let preview = Preview {
        format: found.format,
        count: found.entries.len(),
        skipped: found.skipped,
        invalid_totp: found.invalid_totp,
    };
    let mut vault = app.vault();
    vault.session()?;
    vault.import = Some(found);
    Ok(Some(preview))
}

#[tauri::command(async)]
pub fn import_commit(app: State<'_, App>) -> Reply<usize> {
    let mut vault = app.vault();
    let found = vault.import.take().ok_or(Error::NotFound)?;
    let count = found.entries.len();
    vault.with_session(|s| s.transact(|p| found.entries.into_iter().try_for_each(|e| p.add(e, now()).map(drop))))?;
    Ok(count)
}

#[tauri::command]
pub fn import_cancel(app: State<'_, App>) {
    app.vault().import = None;
}
