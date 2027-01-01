//! Dialogos nativos. Se abren desde Rust: la interfaz nunca maneja rutas.
use std::path::PathBuf;
use tauri::WebviewWindow;

#[cfg(not(feature = "e2e"))]
pub fn open_file(window: &WebviewWindow, title: &str, kind: &str, extensions: &[&str]) -> Option<PathBuf> {
    rfd::FileDialog::new().set_parent(window).set_title(title).add_filter(kind, extensions).pick_file()
}

#[cfg(not(feature = "e2e"))]
pub fn save_vault(window: &WebviewWindow, title: &str, name: &str) -> Option<PathBuf> {
    let dialog = rfd::FileDialog::new().set_parent(window).set_title(title).set_file_name(name);
    dialog.add_filter("Bóveda de PassGestor", &["vault"]).save_file().map(with_extension)
}

/// Anade `.vault` si falta, sin sustituir otros puntos del nombre.
fn with_extension(path: PathBuf) -> PathBuf {
    if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("vault")) {
        return path;
    }
    let mut text = path.into_os_string();
    text.push(".vault");
    text.into()
}

#[cfg(feature = "e2e")]
pub fn e2e_folder() -> PathBuf {
    std::env::var_os("PASSGESTOR_E2E_FOLDER").expect("PASSGESTOR_E2E_FOLDER").into()
}

#[cfg(feature = "e2e")]
fn scripted() -> Option<PathBuf> {
    let text = std::fs::read_to_string(e2e_folder().join("dialog.txt")).ok()?;
    (!text.is_empty()).then(|| text.into())
}

#[cfg(feature = "e2e")]
pub fn open_file(_: &WebviewWindow, _: &str, _: &str, _: &[&str]) -> Option<PathBuf> {
    scripted()
}

#[cfg(feature = "e2e")]
pub fn save_vault(_: &WebviewWindow, _: &str, _: &str) -> Option<PathBuf> {
    scripted().map(with_extension)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_is_added_once() {
        for (given, expected) in
            [("a", "a.vault"), ("a.vault", "a.vault"), ("a.VAULT", "a.VAULT"), ("a.b", "a.b.vault")]
        {
            assert_eq!(with_extension(given.into()), PathBuf::from(expected));
        }
    }
}
