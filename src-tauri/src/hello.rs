//! Equipos autorizados a abrir con Windows Hello. El registro se guarda fuera de
//! la boveda y solo contiene la DEK **cifrada**: sin la clave del TPM no sirve.
use crate::dto::Failure;
use crate::settings::write_json;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use vault_core::DeviceWrap;
use vault_core::model::Id;

const DAY: u64 = 86_400;
pub const MAX_DAYS: u32 = 90;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Device {
    /// Nombre de la clave en Windows; aleatorio, no identifica la boveda.
    pub name: String,
    pub challenge: [u8; 32],
    pub wrap: DeviceWrap,
    /// Ultima vez que se abrio con la contrasena maestra.
    pub password_at: u64,
    /// Dias que se puede pasar sin escribirla.
    pub max_days: u32,
}

impl Device {
    /// Un reloj atrasado cuenta como caducado. Es una politica de la aplicacion para
    /// no olvidar la contrasena, no una barrera criptografica.
    pub fn expired(&self, now: u64) -> bool {
        now < self.password_at || now - self.password_at >= u64::from(self.max_days) * DAY
    }
}

#[derive(Debug)]
pub struct Devices {
    file: PathBuf,
    list: Vec<Device>,
}

impl Devices {
    /// Un registro danado equivale a no tener ninguno: se usara la contrasena.
    pub fn load(folder: &Path) -> Self {
        let file = folder.join("hello.json");
        let list = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Self { file, list }
    }

    pub fn find(&self, vault_id: [u8; 16]) -> Option<&Device> {
        self.list.iter().find(|d| d.wrap.vault_id == vault_id)
    }

    /// Guarda el registro y devuelve el nombre de la clave que sustituye, si la habia.
    pub fn insert(&mut self, device: Device) -> io::Result<Option<String>> {
        let old = self.take(device.wrap.vault_id);
        self.list.push(device);
        self.save()?;
        Ok(old)
    }

    /// Elimina el registro y devuelve el nombre de su clave para borrarla tambien.
    pub fn remove(&mut self, vault_id: [u8; 16]) -> Option<String> {
        let old = self.take(vault_id)?;
        let _ = self.save();
        Some(old)
    }

    pub fn password_used(&mut self, vault_id: [u8; 16], now: u64) {
        self.edit(vault_id, |d| d.password_at = now);
    }

    pub fn set_days(&mut self, vault_id: [u8; 16], days: u32) {
        self.edit(vault_id, |d| d.max_days = days);
    }

    fn edit(&mut self, vault_id: [u8; 16], change: impl FnOnce(&mut Device)) {
        if let Some(d) = self.list.iter_mut().find(|d| d.wrap.vault_id == vault_id) {
            change(d);
            let _ = self.save();
        }
    }

    fn take(&mut self, vault_id: [u8; 16]) -> Option<String> {
        let at = self.list.iter().position(|d| d.wrap.vault_id == vault_id)?;
        Some(self.list.remove(at).name)
    }

    fn save(&self) -> io::Result<()> {
        write_json(&self.file, &self.list)
    }
}

pub fn new_name() -> Result<String, Failure> {
    Ok(format!("PassGestor-{}", Id::random()?))
}

impl From<os_guard::hello::HelloError> for Failure {
    fn from(e: os_guard::hello::HelloError) -> Self {
        use os_guard::hello::HelloError;
        match e {
            HelloError::Canceled => Self::HELLO_CANCELED,
            HelloError::Unavailable => Self::HELLO_UNAVAILABLE,
            HelloError::Missing => vault_core::Error::StaleDeviceKey.into(),
        }
    }
}

#[cfg(not(feature = "e2e"))]
pub use os_guard::hello as backend;

/// Windows Hello exige a una persona: la prueba de extremo a extremo lo simula con
/// archivos. `hello.txt` decide si el "usuario" acepta o cancela.
#[cfg(feature = "e2e")]
pub mod backend {
    use crate::dialogs::e2e_folder;
    use os_guard::hello::HelloError;

    fn ask() -> Result<(), HelloError> {
        let canceled = std::fs::read_to_string(e2e_folder().join("hello.txt")).is_ok_and(|t| t == "cancelar");
        if canceled { Err(HelloError::Canceled) } else { Ok(()) }
    }
    pub fn is_available() -> bool {
        true
    }
    pub fn create(name: &str) -> Result<(), HelloError> {
        ask()?;
        std::fs::write(e2e_folder().join(name), "").map_err(|_| HelloError::Unavailable)
    }
    pub fn sign(name: &str, challenge: &[u8; 32]) -> Result<Vec<u8>, HelloError> {
        if !e2e_folder().join(name).exists() {
            return Err(HelloError::Missing);
        }
        ask()?;
        Ok(name.bytes().cycle().zip(challenge.iter().cycle()).map(|(a, b)| a ^ b).take(256).collect())
    }
    pub fn delete(name: &str) {
        let _ = std::fs::remove_file(e2e_folder().join(name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Store;
    use crate::state::App;
    use secrecy::SecretString;
    use vault_core::storage::StdFs;
    use vault_core::{KdfParams, Session};

    fn device(dir: &Path, file: &str) -> Device {
        let password = SecretString::from("caballo-correcto-grapa-bateria");
        let path = dir.join(file);
        let (s, _) = Session::create(std::sync::Arc::new(StdFs), &path, "x", &password, KdfParams::default(), false)
            .expect("crear");
        let wrap = s.wrap_for_device(&password, &[7; 256]).expect("envolver");
        Device { name: file.into(), challenge: [1; 32], wrap, password_at: 1000 * DAY, max_days: 14 }
    }

    #[test]
    fn expiry_boundaries() {
        let dir = tempfile::tempdir().expect("dir");
        let d = device(dir.path(), "a.vault");
        let t = d.password_at;
        assert!(!d.expired(t) && !d.expired(t + 14 * DAY - 1));
        assert!(d.expired(t + 14 * DAY) && d.expired(t + 999 * DAY));
        assert!(d.expired(t - 1), "atrasar el reloj no alarga el plazo");
    }

    #[test]
    fn records_persist_and_are_replaced_per_vault() {
        let dir = tempfile::tempdir().expect("dir");
        let (a, b) = (device(dir.path(), "a.vault"), device(dir.path(), "b.vault"));
        let (ida, idb) = (a.wrap.vault_id, b.wrap.vault_id);
        let mut list = Devices::load(dir.path());
        assert_eq!(list.insert(a.clone()).expect("guardar"), None);
        assert_eq!(list.insert(b).expect("guardar"), None);
        let renewed = Device { name: "nueva".into(), ..a };
        assert_eq!(list.insert(renewed).expect("guardar").as_deref(), Some("a.vault"), "devuelve la clave sustituida");
        list.password_used(ida, 5);
        list.set_days(ida, 30);
        let mut list = Devices::load(dir.path());
        let found = list.find(ida).expect("registro");
        assert_eq!((found.name.as_str(), found.password_at, found.max_days), ("nueva", 5, 30));
        assert_eq!(list.remove(ida).as_deref(), Some("nueva"));
        assert_eq!(list.remove(ida), None);
        let list = Devices::load(dir.path());
        assert!(list.find(ida).is_none() && list.find(idb).is_some());
    }

    #[test]
    fn nothing_is_enabled_by_default_and_damage_is_harmless() {
        let dir = tempfile::tempdir().expect("dir");
        assert!(Devices::load(dir.path()).list.is_empty());
        std::fs::write(dir.path().join("hello.json"), b"[{mal").expect("escribir");
        assert!(Devices::load(dir.path()).list.is_empty());
        let app = App::new(Store::load(dir.path()), Devices::load(dir.path()));
        assert!(!app.revoke_hello([0; 16]));
    }
}
