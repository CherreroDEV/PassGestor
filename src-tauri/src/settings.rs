//! Preferencias sin cifrar: tema, bovedas recientes y ultima revision vista.
//! Nada de lo que hay aqui es secreto ni afecta a la seguridad de la boveda.
use os_guard::NativeFs;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use vault_core::model::Id;
use vault_core::storage::VaultFs;

const MAX_RECENT: usize = 10;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Recent {
    pub id: String,
    pub path: PathBuf,
    pub vault_id: [u8; 16],
    pub last_revision: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Data {
    theme: Theme,
    /// Seguir en el area de notificacion al cerrar la ventana.
    tray: bool,
    recent: Vec<Recent>,
}

#[derive(Debug)]
pub struct Store {
    file: PathBuf,
    data: Data,
}

/// Junto al ejecutable si existe `portable.flag`; si no, en los datos locales del usuario.
pub fn data_folder() -> io::Result<PathBuf> {
    let folder = match portable_folder() {
        Some(p) => p,
        None => {
            let base = std::env::var_os("LOCALAPPDATA").ok_or(io::ErrorKind::NotFound)?;
            // El instalador usa `%LOCALAPPDATA%\PassGestor` para el programa: no mezclarlos.
            PathBuf::from(base).join("app.passgestor.desktop")
        }
    };
    std::fs::create_dir_all(&folder)?;
    Ok(folder)
}

pub fn portable_folder() -> Option<PathBuf> {
    let folder = std::env::current_exe().ok()?.parent()?.to_path_buf();
    folder.join("portable.flag").is_file().then(|| folder.join("PassGestorData"))
}

impl Store {
    /// Un archivo ausente o danado equivale a las preferencias por defecto.
    pub fn load(folder: &Path) -> Self {
        let file = folder.join("settings.json");
        let data = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Self { file, data }
    }

    pub fn theme(&self) -> Theme {
        self.data.theme
    }

    pub fn set_theme(&mut self, theme: Theme) {
        self.data.theme = theme;
        self.save();
    }

    pub fn tray(&self) -> bool {
        self.data.tray
    }

    pub fn set_tray(&mut self, enabled: bool) {
        self.data.tray = enabled;
        self.save();
    }

    pub fn recent(&self) -> &[Recent] {
        &self.data.recent
    }

    pub fn forget(&mut self, id: &str) {
        self.data.recent.retain(|r| r.id != id);
        self.save();
    }

    /// Registra la apertura. Devuelve `true` si la boveda es mas antigua que la
    /// ultima version vista: alguien pudo reponer una copia anterior.
    pub fn opened(&mut self, path: &Path, vault_id: [u8; 16], revision: u64) -> bool {
        let same_vault = self.data.recent.iter().filter(|r| r.vault_id == vault_id);
        let seen = same_vault.map(|r| r.last_revision).max().unwrap_or(0);
        let old = self.data.recent.iter().position(|r| r.path == path).map(|i| self.data.recent.remove(i));
        let id = old.map(|r| r.id).or_else(|| Id::random().ok().map(|i| i.to_string())).unwrap_or_default();
        self.data.recent.insert(0, Recent { id, path: path.to_owned(), vault_id, last_revision: revision });
        self.data.recent.truncate(MAX_RECENT);
        self.save();
        revision < seen
    }

    pub fn saw_revision(&mut self, path: &Path, revision: u64) {
        if let Some(r) = self.data.recent.iter_mut().find(|r| r.path == path) {
            r.last_revision = revision;
            self.save();
        }
    }

    // Perder una preferencia no justifica interrumpir al usuario.
    fn save(&self) {
        let _ = write_json(&self.file, &self.data);
    }
}

/// Sustituye un archivo JSON de forma atomica.
pub fn write_json(file: &Path, data: &impl Serialize) -> io::Result<()> {
    let json = serde_json::to_vec_pretty(data)?;
    let temp = file.with_extension("json.tmp");
    let _ = std::fs::remove_file(&temp);
    NativeFs.write_new_synced(&temp, &json)?;
    NativeFs.replace(&temp, file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recents_and_rollback_detection() {
        let dir = tempfile::tempdir().expect("dir");
        let mut s = Store::load(dir.path());
        assert_eq!(s.theme(), Theme::Dark);
        let (a, b) = (dir.path().join("a.vault"), dir.path().join("b.vault"));
        assert!(!s.opened(&a, [1; 16], 5));
        s.saw_revision(&a, 9);
        assert!(!s.opened(&a, [1; 16], 9));
        assert!(!s.opened(&b, [2; 16], 1), "otra boveda no se compara");
        let mut s = Store::load(dir.path());
        assert!(s.opened(&a, [1; 16], 8), "una version anterior se detecta tras reiniciar");
        assert!(!s.opened(&a, [1; 16], 8), "y se avisa una sola vez");
        assert_eq!(s.recent().len(), 2);
        assert_eq!(s.recent()[0].path, a);
        let id = s.recent()[0].id.clone();
        s.forget(&id);
        assert_eq!(Store::load(dir.path()).recent().len(), 1);
    }

    #[test]
    fn tray_is_off_by_default_and_remembered() {
        let dir = tempfile::tempdir().expect("dir");
        let mut s = Store::load(dir.path());
        assert!(!s.tray());
        s.set_tray(true);
        assert!(Store::load(dir.path()).tray());
        // Un archivo de una version anterior, sin el campo, sigue siendo valido.
        std::fs::write(dir.path().join("settings.json"), br#"{"theme":"light","recent":[]}"#).expect("escribir");
        let s = Store::load(dir.path());
        assert!(!s.tray() && s.theme() == Theme::Light);
    }

    #[test]
    fn damaged_settings_fall_back_to_defaults() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("settings.json"), b"{mal").expect("escribir");
        assert!(Store::load(dir.path()).recent().is_empty());
    }
}
