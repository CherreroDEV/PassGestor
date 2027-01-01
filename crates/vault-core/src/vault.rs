//! Ciclo de vida de una boveda abierta.
use crate::crypto::{self, DeviceWrap, KdfParams};
use crate::format::{HEADER_LEN, Header, MAX_CONTENT, SlotType, TAG_LEN, padded_len};
use crate::model::Payload;
use crate::rng::Entropy;
use crate::storage::{self, Backup, Expect, VaultFs, VaultLock};
use crate::strength::{check_master, normalize};
use crate::{Error, Key32, RecoveryKey, Result, migrate, rng};
use getrandom::SysRng;
use secrecy::SecretString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Boveda desbloqueada. Contiene la DEK y el contenido, pero **no** la KEK:
/// guardar no la necesita. Al destruirse borra las claves y libera el bloqueo.
pub struct Session {
    fs: Arc<dyn VaultFs>,
    path: PathBuf,
    /// Cabecera de la ultima version confirmada en disco.
    header: Header,
    dek: Key32,
    payload: Payload,
    _lock: VaultLock,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session([REDACTED])")
    }
}

impl Session {
    pub fn create(
        fs: Arc<dyn VaultFs>,
        path: &Path,
        name: &str,
        password: &SecretString,
        params: KdfParams,
        with_recovery: bool,
    ) -> Result<(Self, Option<RecoveryKey>)> {
        check_master(password)?;
        let path = storage::resolve(&*fs, path)?;
        let lock = VaultLock::acquire(&path)?;
        let payload = Payload::new(name, now());
        let vault_id = rng::array(&mut SysRng)?;
        let (header, dek, recovery) = new_keys(&mut SysRng, vault_id, password, params, with_recovery)?;
        let header = write(&*fs, &path, &header, &dek, &payload, &Expect::Absent)?;
        Ok((Self { fs, path, header, dek, payload, _lock: lock }, recovery))
    }

    pub fn open(fs: Arc<dyn VaultFs>, path: &Path, password: &SecretString) -> Result<Self> {
        let (path, lock, bytes) = prepare(&*fs, path)?;
        let secret = normalize(password)?;
        let (header, dek, payload) = open_bytes(bytes, SlotType::Password, secret.as_bytes())?;
        Ok(Self { fs, path, header, dek, payload, _lock: lock })
    }

    /// Abre con una clave de este equipo creada por `wrap_for_device`. Si la DEK ha
    /// rotado desde entonces, devuelve `StaleDeviceKey`: hace falta la contrasena.
    pub fn open_with_device(fs: Arc<dyn VaultFs>, path: &Path, wrap: &DeviceWrap, secret: &[u8]) -> Result<Self> {
        let (path, lock, bytes) = prepare(&*fs, path)?;
        if Header::parse(&bytes)?.vault_id != wrap.vault_id {
            return Err(Error::StaleDeviceKey);
        }
        let dek = crypto::unwrap_for_device(wrap, secret)?;
        // Una DEK antigua y un archivo danado son indistinguibles aqui; la contrasena lo aclara.
        let (header, payload) = open_with_dek(bytes, &dek).map_err(|e| match e {
            Error::Tampered => Error::StaleDeviceKey,
            other => other,
        })?;
        Ok(Self { fs, path, header, dek, payload, _lock: lock })
    }

    /// Envuelve la DEK con el secreto de este equipo. Exige la contrasena maestra.
    pub fn wrap_for_device(&self, password: &SecretString, secret: &[u8]) -> Result<DeviceWrap> {
        self.verify_password(password)?;
        crypto::wrap_for_device(&mut SysRng, &self.header.vault_id, secret, &self.dek)
    }

    /// Abre con la clave de recuperacion. Obliga a fijar otra contrasena y emite
    /// una clave nueva: la usada queda invalidada.
    pub fn recover(
        fs: Arc<dyn VaultFs>,
        path: &Path,
        key: &RecoveryKey,
        new_password: &SecretString,
    ) -> Result<(Self, RecoveryKey)> {
        check_master(new_password)?;
        let (path, lock, bytes) = prepare(&*fs, path)?;
        let (header, dek, payload) = open_bytes(bytes, SlotType::Recovery, key.bytes())?;
        let mut session = Self { fs, path, header, dek, payload, _lock: lock };
        let params = session.header.password.params;
        let recovery = session.rotate(new_password, params, true)?.ok_or(Error::Crypto)?;
        Ok((session, recovery))
    }

    pub fn payload(&self) -> &Payload {
        &self.payload
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn vault_id(&self) -> [u8; 16] {
        self.header.vault_id
    }

    pub fn has_recovery(&self) -> bool {
        self.header.recovery.is_some()
    }

    pub fn kdf_params(&self) -> KdfParams {
        self.header.password.params
    }

    /// Region de la DEK, para fijarla en RAM.
    pub fn key_region(&self) -> (*const u8, usize) {
        self.dek.memory_region()
    }

    /// Aplica un cambio y lo guarda. Si algo falla, el contenido en memoria
    /// vuelve a ser el que hay en disco.
    pub fn transact<T>(&mut self, edit: impl FnOnce(&mut Payload) -> Result<T>) -> Result<T> {
        let mut next = self.payload.clone();
        let out = edit(&mut next)?;
        let (header, next) = self.persist(&self.header, &self.dek, next)?;
        self.header = header;
        self.payload = next;
        Ok(out)
    }

    /// Cambia la contrasena maestra y **rota la DEK**: quien tenga una copia
    /// antigua y la contrasena anterior no podra leer las versiones futuras.
    pub fn change_password(&mut self, current: &SecretString, next: &SecretString) -> Result<Option<RecoveryKey>> {
        check_master(next)?;
        self.verify_password(current)?;
        self.rotate(next, self.kdf_params(), self.has_recovery())
    }

    /// Activa (o renueva) la clave de recuperacion, o la revoca rotando la DEK.
    pub fn set_recovery(&mut self, password: &SecretString, enabled: bool) -> Result<Option<RecoveryKey>> {
        self.verify_password(password)?;
        if !enabled || self.has_recovery() {
            return self.rotate(password, self.kdf_params(), enabled);
        }
        let key = RecoveryKey::random(&mut SysRng)?;
        let mut header = self.header.clone();
        header.recovery = Some(crypto::wrap_dek(
            &mut SysRng,
            &header.vault_id,
            SlotType::Recovery,
            key.bytes(),
            self.kdf_params(),
            &self.dek,
        )?);
        let (header, payload) = self.persist(&header, &self.dek, self.payload.clone())?;
        self.header = header;
        self.payload = payload;
        Ok(Some(key))
    }

    /// Cambia el coste del KDF de la contrasena conservando la DEK.
    pub fn upgrade_kdf(&mut self, password: &SecretString, params: KdfParams) -> Result<()> {
        self.verify_password(password)?;
        let secret = normalize(password)?;
        let mut header = self.header.clone();
        header.password =
            crypto::wrap_dek(&mut SysRng, &header.vault_id, SlotType::Password, secret.as_bytes(), params, &self.dek)?;
        let (header, payload) = self.persist(&header, &self.dek, self.payload.clone())?;
        self.header = header;
        self.payload = payload;
        Ok(())
    }

    /// Escribe una copia independiente, con otra DEK y otro `vault_id`.
    pub fn export(&self, path: &Path, current: &SecretString, export_password: &SecretString) -> Result<()> {
        check_master(export_password)?;
        self.verify_password(current)?;
        let path = storage::resolve(&*self.fs, path)?;
        let _lock = VaultLock::acquire(&path)?;
        let vault_id = rng::array(&mut SysRng)?;
        let (header, dek, _) = new_keys(&mut SysRng, vault_id, export_password, self.kdf_params(), false)?;
        write(&*self.fs, &path, &header, &dek, &self.payload, &Expect::Absent)?;
        Ok(())
    }

    /// Comprueba la contrasena antes de una operacion sensible.
    pub fn verify_password(&self, password: &SecretString) -> Result<()> {
        let secret = normalize(password)?;
        let dek = crypto::unwrap_dek(&self.header.vault_id, &self.header.password, secret.as_bytes())?;
        if dek.same_as(&self.dek) { Ok(()) } else { Err(Error::UnlockFailed) }
    }

    /// Elimina todas las copias; las antiguas siguen abriendose con contrasenas previas.
    pub fn purge_backups(&self, password: &SecretString) -> Result<usize> {
        self.verify_password(password)?;
        let backups = storage::list_backups(&self.path);
        for b in &backups {
            self.fs.remove(&b.path)?;
        }
        Ok(backups.len())
    }

    fn rotate(&mut self, password: &SecretString, params: KdfParams, recovery: bool) -> Result<Option<RecoveryKey>> {
        let (header, dek, key) = new_keys(&mut SysRng, self.header.vault_id, password, params, recovery)?;
        let (header, payload) = self.persist(&header, &dek, self.payload.clone())?;
        self.header = header;
        self.dek = dek;
        self.payload = payload;
        Ok(key)
    }

    fn persist(&self, header: &Header, dek: &Key32, mut payload: Payload) -> Result<(Header, Payload)> {
        payload.revision = self.payload.revision + 1;
        payload.modified_at = now();
        let expect = Expect::Nonce(&self.header.payload_nonce);
        let header = write(&*self.fs, &self.path, header, dek, &payload, &expect)?;
        Ok((header, payload))
    }
}

/// Repone una copia tras comprobar que se abre con `password`. La version
/// vigente, aunque este danada, se conserva a su vez como copia.
pub fn restore_backup(fs: &dyn VaultFs, path: &Path, id: u64, password: &SecretString) -> Result<()> {
    let path = storage::resolve(fs, path)?;
    let _lock = VaultLock::acquire(&path)?;
    let Backup { path: source, .. } =
        storage::list_backups(&path).into_iter().find(|b| b.id == id).ok_or(Error::NotFound)?;
    let bytes = read_file(fs, &source)?;
    let secret = normalize(password)?;
    let verify = |b: Vec<u8>| open_bytes(b, SlotType::Password, secret.as_bytes()).map(drop);
    storage::commit(fs, &mut SysRng, &path, &bytes, &Expect::Anything, &verify)
}

fn now() -> u64 {
    storage::now_ms() / 1000
}

fn prepare(fs: &dyn VaultFs, path: &Path) -> Result<(PathBuf, VaultLock, Vec<u8>)> {
    let path = storage::resolve(fs, path)?;
    if !path.is_file() {
        return Err(Error::NotFound);
    }
    let lock = VaultLock::acquire(&path)?;
    storage::clean_temps(fs, &path);
    let bytes = read_file(fs, &path)?;
    Ok((path, lock, bytes))
}

fn read_file(fs: &dyn VaultFs, path: &Path) -> Result<Vec<u8>> {
    fs.read(path).map_err(|e| match e.kind() {
        io::ErrorKind::FileTooLarge => Error::NotAVault,
        _ => e.into(),
    })
}

/// DEK nueva envuelta en slots nuevos. Nonce y longitud se fijan al sellar.
pub(crate) fn new_keys(
    rng: &mut dyn Entropy,
    vault_id: [u8; 16],
    password: &SecretString,
    params: KdfParams,
    with_recovery: bool,
) -> Result<(Header, Key32, Option<RecoveryKey>)> {
    let dek = Key32::random(rng)?;
    let secret = normalize(password)?;
    let slot = crypto::wrap_dek(rng, &vault_id, SlotType::Password, secret.as_bytes(), params, &dek)?;
    let key = if with_recovery { Some(RecoveryKey::random(rng)?) } else { None };
    let recovery = match &key {
        Some(k) => Some(crypto::wrap_dek(rng, &vault_id, SlotType::Recovery, k.bytes(), params, &dek)?),
        None => None,
    };
    Ok((Header { vault_id, password: slot, recovery, payload_nonce: [0; 24], payload_len: 0 }, dek, key))
}

fn write(
    fs: &dyn VaultFs,
    path: &Path,
    header: &Header,
    dek: &Key32,
    payload: &Payload,
    expect: &Expect<'_>,
) -> Result<Header> {
    let (header, file) = seal(&mut SysRng, header, dek, payload)?;
    let verify = |bytes: Vec<u8>| {
        let (h, p) = open_with_dek(bytes, dek)?;
        if h == header && p == *payload { Ok(()) } else { Err(Error::Crypto) }
    };
    storage::commit(fs, &mut SysRng, path, &file, expect, &verify)?;
    Ok(header)
}

/// Produce el archivo completo. Los slots se copian tal cual; `payload_nonce`
/// es nuevo en cada llamada y la cabecera resultante completa es el AAD.
pub(crate) fn seal(
    rng: &mut dyn Entropy,
    header: &Header,
    dek: &Key32,
    payload: &Payload,
) -> Result<(Header, Vec<u8>)> {
    payload.validate()?;
    // Medir antes de serializar evita que el buffer crezca y deje copias en claro.
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, payload).map_err(|_| Error::MalformedPayload)?;
    let content = 8 + counter.0;
    if content > MAX_CONTENT {
        return Err(Error::TooLarge);
    }
    let extra = usize::from(rng::array::<1>(rng)?[0] & 3);
    let plain_len = padded_len(content, extra);

    let mut header = header.clone();
    header.payload_nonce = rng::array(rng)?;
    header.payload_len = (plain_len + TAG_LEN) as u64;
    let raw_header = header.to_bytes();

    let mut file = Zeroizing::new(Vec::with_capacity(HEADER_LEN + plain_len + TAG_LEN));
    file.extend_from_slice(&raw_header);
    file.extend_from_slice(&(counter.0 as u64).to_le_bytes());
    serde_json::to_writer(&mut *file, payload).map_err(|_| Error::MalformedPayload)?;
    file.resize(HEADER_LEN + plain_len, 0);
    let tag = crypto::seal_payload(dek, &header.payload_nonce, &raw_header, &mut file[HEADER_LEN..])?;
    file.extend_from_slice(&tag);
    Ok((header, std::mem::take(&mut *file)))
}

pub(crate) fn open_bytes(file: Vec<u8>, kind: SlotType, secret: &[u8]) -> Result<(Header, Key32, Payload)> {
    let header = Header::parse(&file)?;
    let slot = match kind {
        SlotType::Password => &header.password,
        SlotType::Recovery => header.recovery.as_ref().ok_or(Error::NoRecovery)?,
    };
    let dek = crypto::unwrap_dek(&header.vault_id, slot, secret)?;
    let (header, payload) = open_with_dek(file, &dek)?;
    Ok((header, dek, payload))
}

pub(crate) fn open_with_dek(file: Vec<u8>, dek: &Key32) -> Result<(Header, Payload)> {
    let mut file = Zeroizing::new(file);
    let header = Header::parse(&file)?;
    let (raw_header, body) = file.split_first_chunk_mut::<HEADER_LEN>().ok_or(Error::MalformedHeader)?;
    let (data, tag) = body.split_at_mut(body.len() - TAG_LEN);
    crypto::open_payload(dek, &header.payload_nonce, raw_header, data, tag)?;

    let (len, rest) = data.split_first_chunk::<8>().ok_or(Error::MalformedPayload)?;
    let len = usize::try_from(u64::from_le_bytes(*len)).map_err(|_| Error::MalformedPayload)?;
    let json = rest.get(..len).ok_or(Error::MalformedPayload)?;
    let payload = migrate::parse(json)?;
    payload.validate().map_err(|_| Error::MalformedPayload)?;
    Ok((header, payload))
}

struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
