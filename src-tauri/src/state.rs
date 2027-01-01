//! Estado del backend: el unico lugar donde vive una boveda abierta.
use crate::clipboard::Clipboard;
use crate::dto::Failure;
use crate::hello::{self, Devices};
use crate::lifecycle::Reason;
use crate::settings::Store;
use os_guard::{LockedRegion, NativeFs};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;
use vault_core::import::Import;
use vault_core::model::{Id, PasswordOrigin};
use vault_core::{Secret, Session};

/// Un panico en otro hilo no debe impedir bloquear la boveda.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct App {
    pub fs: Arc<NativeFs>,
    pub clipboard: Clipboard,
    pub store: Mutex<Store>,
    pub hello: Mutex<Devices>,
    vault: Mutex<Vault>,
    activity: Mutex<Instant>,
}

#[derive(Default)]
pub struct Vault {
    open: Option<Open>,
    pub import: Option<Import>,
    /// Ultimas contrasenas generadas, para reconocer su entropia exacta al guardarlas
    /// sin fiarse de lo que declare la interfaz.
    generated: Vec<(Secret, f64)>,
    /// Archivos elegidos en un dialogo que aun no figuran en recientes.
    chosen: HashMap<String, PathBuf>,
    pub last_lock: Option<Reason>,
    /// Aumenta con cada bloqueo: una apertura iniciada antes ya no es valida.
    epoch: u64,
}

struct Open {
    session: Session,
    /// La pagina de la DEK, fija en RAM. Cambia cuando la clave rota.
    _page: Option<LockedRegion>,
}

impl Vault {
    pub fn session(&self) -> Result<&Session, Failure> {
        self.open.as_ref().map(|o| &o.session).ok_or(Failure::LOCKED)
    }

    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Ejecuta una operacion que puede escribir en disco o rotar la clave.
    pub fn with_session<T>(&mut self, run: impl FnOnce(&mut Session) -> vault_core::Result<T>) -> Result<T, Failure> {
        let open = self.open.as_mut().ok_or(Failure::LOCKED)?;
        let before = open.session.key_region().0;
        let result = run(&mut open.session);
        if open.session.key_region().0 != before {
            open._page = LockedRegion::new(open.session.key_region());
        }
        Ok(result?)
    }

    pub fn remember_generated(&mut self, value: Secret, bits: f64) {
        self.generated.insert(0, (value, bits));
        self.generated.truncate(10);
    }

    pub fn origin_of(&self, password: &Secret) -> PasswordOrigin {
        let found = self.generated.iter().find(|(p, _)| p == password);
        found.map_or(PasswordOrigin::Manual, |(_, bits)| PasswordOrigin::Generated { entropy_bits: *bits })
    }
}

impl App {
    pub fn new(store: Store, devices: Devices) -> Self {
        Self {
            fs: Arc::new(NativeFs),
            clipboard: Clipboard::default(),
            store: Mutex::new(store),
            hello: Mutex::new(devices),
            vault: Mutex::default(),
            activity: Mutex::new(Instant::now()),
        }
    }

    pub fn vault(&self) -> MutexGuard<'_, Vault> {
        lock(&self.vault)
    }

    /// Retira Windows Hello de una boveda y borra su clave. Devuelve si estaba activo.
    pub fn revoke_hello(&self, vault_id: [u8; 16]) -> bool {
        let name = lock(&self.hello).remove(vault_id);
        name.inspect(|n| hello::backend::delete(n)).is_some()
    }

    pub fn touch(&self) {
        *lock(&self.activity) = Instant::now();
    }

    pub fn idle_secs(&self) -> u64 {
        lock(&self.activity).elapsed().as_secs()
    }

    pub fn remember_choice(&self, path: PathBuf) -> Result<String, Failure> {
        let id = Id::random()?.to_string();
        self.vault().chosen.insert(id.clone(), path);
        Ok(id)
    }

    pub fn path_of(&self, reference: &str) -> Result<PathBuf, Failure> {
        if let Some(p) = self.vault().chosen.get(reference) {
            return Ok(p.clone());
        }
        let store = lock(&self.store);
        let found = store.recent().iter().find(|r| r.id == reference);
        found.map(|r| r.path.clone()).ok_or(vault_core::Error::NotFound.into())
    }

    /// Abre una sesion con `run` y la instala. Derivar la clave tarda: si mientras
    /// tanto se bloquea el equipo, el resultado se descarta. Devuelve ademas si la
    /// boveda es mas antigua que la ultima vista.
    pub fn install<T>(&self, run: impl FnOnce() -> vault_core::Result<(Session, T)>) -> Result<(T, bool), Failure> {
        let epoch = {
            let vault = self.vault();
            if vault.is_open() {
                return Err(vault_core::Error::InUse.into());
            }
            vault.epoch
        };
        let (session, extra) = run()?;
        let mut vault = self.vault();
        if vault.epoch != epoch || vault.is_open() {
            return Err(Failure::LOCKED);
        }
        let revision = session.payload().revision;
        let old = lock(&self.store).opened(session.path(), session.vault_id(), revision);
        vault.chosen.clear();
        vault.open = Some(Open { _page: LockedRegion::new(session.key_region()), session });
        drop(vault);
        self.touch();
        Ok((extra, old))
    }

    /// Destruye claves y contenido. Espera al guardado en curso, si lo hay.
    /// Devuelve si habia una boveda abierta.
    pub fn lock(&self, reason: Reason) -> bool {
        let mut vault = self.vault();
        vault.epoch += 1;
        vault.import = None;
        vault.generated.clear();
        let Some(open) = vault.open.take() else { return false };
        vault.last_lock = Some(reason);
        lock(&self.store).saw_revision(open.session.path(), open.session.payload().revision);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;
    use vault_core::{Error, KdfParams};

    fn app() -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().expect("dir");
        let app = App::new(Store::load(dir.path()), Devices::load(dir.path()));
        (dir, app)
    }

    fn create(app: &App, dir: &tempfile::TempDir) -> vault_core::Result<(Session, ())> {
        let password = SecretString::from("caballo-correcto-grapa-bateria");
        let path = dir.path().join("x.vault");
        Session::create(app.fs.clone(), &path, "x", &password, KdfParams::default(), false).map(|(s, _)| (s, ()))
    }

    #[test]
    fn locking_destroys_the_session_and_releases_the_file() {
        let (dir, app) = app();
        app.install(|| create(&app, &dir)).expect("abrir");
        app.vault().remember_generated(Secret::new("abc"), 50.0);
        assert!(app.vault().is_open() && dir.path().join("x.vault.lock").exists());
        assert!(app.lock(Reason::Idle));
        let vault = app.vault();
        assert_eq!(vault.session().err(), Some(Failure::LOCKED));
        assert_eq!(vault.origin_of(&Secret::new("abc")), PasswordOrigin::Manual);
        assert!(!dir.path().join("x.vault.lock").exists());
        drop(vault);
        assert!(!app.lock(Reason::Idle), "bloquear dos veces es inocuo");
    }

    /// El equipo se bloquea mientras se deriva la clave.
    #[test]
    fn an_unlock_interrupted_by_a_lock_is_discarded() {
        let (dir, app) = app();
        let result = app.install(|| {
            let opened = create(&app, &dir);
            app.lock(Reason::System);
            opened
        });
        assert_eq!(result.err(), Some(Failure::LOCKED));
        assert!(!app.vault().is_open() && !dir.path().join("x.vault.lock").exists());
    }

    #[test]
    fn only_one_vault_can_be_open() {
        let (dir, app) = app();
        app.install(|| create(&app, &dir)).expect("abrir");
        assert_eq!(app.install(|| create(&app, &dir)).err(), Some(Error::InUse.into()));
    }

    #[test]
    fn exact_entropy_is_recognized_only_for_generated_passwords() {
        let mut v = Vault::default();
        (0..12).for_each(|i| v.remember_generated(Secret::new(&format!("p{i}")), f64::from(i)));
        assert_eq!(v.origin_of(&Secret::new("p11")), PasswordOrigin::Generated { entropy_bits: 11.0 });
        assert_eq!(v.origin_of(&Secret::new("p11x")), PasswordOrigin::Manual);
        assert_eq!(v.origin_of(&Secret::new("p0")), PasswordOrigin::Manual, "solo se recuerdan las 10 ultimas");
    }

    #[test]
    fn unknown_references_are_refused() {
        let (_dir, app) = app();
        assert_eq!(app.path_of("C:\\x.vault").err(), Some(Error::NotFound.into()));
    }
}
