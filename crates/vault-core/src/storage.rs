//! Guardado atomico, copias de seguridad y bloqueo entre procesos.
use crate::format::{HEADER_LEN, Header, MAX_FILE};
use crate::rng::{self, Entropy};
use crate::{Error, Result};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{SystemTime, UNIX_EPOCH};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const KEEP_RECENT: usize = 5;
const KEEP_DAYS: u64 = 7;

/// Operaciones de disco. Los tests la implementan para inyectar fallos y
/// `os-guard` para usar las garantias propias de Windows.
pub trait VaultFs: Send + Sync {
    /// Rechaza ubicaciones de red **antes** de tocar el disco.
    fn check_location(&self, path: &Path) -> Result<()> {
        reject_unc(path)
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        if len > MAX_FILE as u64 {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let mut out = Vec::with_capacity(len as usize);
        Read::by_ref(&mut file).take(MAX_FILE as u64 + 1).read_to_end(&mut out)?;
        Ok(out)
    }

    /// Crea un archivo que no debe existir y lo fuerza a disco (`fsync`).
    fn write_new_synced(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(data)?;
        file.sync_all()
    }

    /// Renombra `from` sobre `to` de forma atomica.
    fn replace(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }
}

/// Implementacion portable sobre la biblioteca estandar.
pub struct StdFs;
impl VaultFs for StdFs {}

/// Rechaza rutas `\\servidor\recurso`: abrirlas generaria trafico SMB.
pub fn reject_unc(path: &Path) -> Result<()> {
    match path.components().next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(_) | Prefix::VerbatimDisk(_) => Ok(()),
            _ => Err(Error::NetworkLocation),
        },
        _ => Ok(()),
    }
}

/// Ruta absoluta unica de la boveda, para que dos alias compartan bloqueo.
pub(crate) fn resolve(fs: &dyn VaultFs, path: &Path) -> Result<PathBuf> {
    fs.check_location(path)?;
    let full = match path.canonicalize() {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let name = path.file_name().ok_or(Error::InvalidInput("ruta"))?;
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
            parent.canonicalize()?.join(name)
        }
        Err(e) => return Err(e.into()),
    };
    // Una unidad asignada o un enlace pueden resolver a una ruta de red.
    fs.check_location(&full)?;
    Ok(full)
}

/// Bloqueo exclusivo mientras la boveda esta abierta. El sistema operativo lo
/// libera aunque el proceso muera, asi que no quedan bloqueos huerfanos.
#[derive(Debug)]
pub(crate) struct VaultLock {
    _file: File,
}

impl VaultLock {
    pub fn acquire(vault: &Path) -> Result<Self> {
        let path = sibling(vault, |name| format!("{name}.lock"));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
            const ERROR_ACCESS_DENIED: i32 = 5;
            const ERROR_SHARING_VIOLATION: i32 = 32;
            options.share_mode(0).custom_flags(FILE_FLAG_DELETE_ON_CLOSE);
            match options.open(&path) {
                Ok(file) => Ok(Self { _file: file }),
                // 5 tambien aparece si el lock de otro proceso se esta borrando.
                Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Err(Error::InUse),
                Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) && path.exists() => Err(Error::InUse),
                Err(e) => Err(e.into()),
            }
        }
        #[cfg(not(windows))]
        {
            let file = options.open(&path)?;
            match file.try_lock() {
                Ok(()) => Ok(Self { _file: file }),
                Err(fs::TryLockError::WouldBlock) => Err(Error::InUse),
                Err(fs::TryLockError::Error(e)) => Err(e.into()),
            }
        }
    }
}

fn sibling(path: &Path, rename: impl FnOnce(&str) -> String) -> PathBuf {
    let name = path.file_name().unwrap_or(OsStr::new("vault")).to_string_lossy();
    path.with_file_name(rename(&name))
}

fn temp_path(path: &Path, rng: &mut dyn Entropy) -> Result<PathBuf> {
    let tag = data_encoding::HEXLOWER.encode(&rng::array::<8>(rng)?);
    Ok(sibling(path, |name| format!(".{name}.{tag}.tmp")))
}

/// Borra temporales propios de un cierre abrupto. Solo con el bloqueo tomado.
pub(crate) fn clean_temps(fs: &dyn VaultFs, vault: &Path) {
    let Some(name) = vault.file_name().map(OsStr::to_string_lossy) else { return };
    let prefix = format!(".{name}.");
    for path in files_in(vault) {
        let file = path.file_name().unwrap_or_default().to_string_lossy();
        let tag = file.strip_prefix(&prefix).and_then(|r| r.strip_suffix(".tmp"));
        if tag.is_some_and(|t| t.len() == 16 && t.bytes().all(|b| b.is_ascii_hexdigit())) {
            let _ = fs.remove(&path);
        }
    }
}

fn files_in(vault: &Path) -> Vec<PathBuf> {
    let Some(dir) = vault.parent() else { return Vec::new() };
    fs::read_dir(dir).map(|d| d.flatten().map(|e| e.path()).collect()).unwrap_or_default()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    /// Milisegundos Unix; identifica la copia.
    pub id: u64,
    pub(crate) path: PathBuf,
}

/// Copias existentes, de la mas reciente a la mas antigua.
pub fn list_backups(vault: &Path) -> Vec<Backup> {
    let Some(name) = vault.file_name().map(OsStr::to_string_lossy) else { return Vec::new() };
    let prefix = format!("{name}.");
    let mut found: Vec<Backup> = files_in(vault)
        .into_iter()
        .filter_map(|path| {
            let file = path.file_name()?.to_string_lossy().into_owned();
            let id = file.strip_prefix(&prefix)?.strip_suffix(".bak")?.parse().ok()?;
            Some(Backup { id, path })
        })
        .collect();
    found.sort_by_key(|b| std::cmp::Reverse(b.id));
    found
}

/// Retencion: las 5 mas recientes y la ultima de cada uno de los ultimos 7 dias.
/// `ids` va de la mas reciente a la mas antigua; devuelve las que sobran.
pub(crate) fn expired(ids: &[u64], now_ms: u64) -> Vec<u64> {
    let today = now_ms / DAY_MS;
    let mut last_day = None;
    let mut out = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let day = id / DAY_MS;
        let newest_of_day = last_day != Some(day);
        last_day = Some(day);
        let daily = newest_of_day && day + KEEP_DAYS > today;
        if i >= KEEP_RECENT && !daily {
            out.push(*id);
        }
    }
    out
}

/// Que se espera encontrar en el destino antes de escribir.
pub(crate) enum Expect<'a> {
    Absent,
    /// El `payload_nonce` identifica de forma unica la ultima version vista.
    Nonce(&'a [u8; 24]),
    Anything,
}

/// Sustituye la boveda por `data`. Si falla antes del renombrado final, el
/// archivo original queda intacto.
pub(crate) fn commit(
    fs: &dyn VaultFs,
    rng: &mut dyn Entropy,
    path: &Path,
    data: &[u8],
    expect: &Expect<'_>,
    verify: &dyn Fn(Vec<u8>) -> Result<()>,
) -> Result<()> {
    // 1. Detectar cambios ajenos.
    let current = match fs.read(path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    match (expect, &current) {
        (Expect::Absent, Some(_)) => return Err(Error::AlreadyExists),
        (Expect::Nonce(_), None) => return Err(Error::Conflict),
        (Expect::Nonce(nonce), Some(bytes))
            if bytes.len() < HEADER_LEN || !Header::parse(bytes).is_ok_and(|h| h.payload_nonce == **nonce) =>
        {
            return Err(Error::Conflict);
        }
        _ => {}
    }

    // 2-3. Temporal en la misma carpeta, forzado a disco y releido.
    let temp = temp_path(path, rng)?;
    let prepared = write_checked(fs, &temp, data).and_then(verify).and_then(|()| match &current {
        // 4. Copia de la version vigente.
        Some(bytes) => backup(fs, rng, path, bytes),
        None => Ok(()),
    });
    // 5. Punto de confirmacion.
    if let Err(e) = prepared.and_then(|()| fs.replace(&temp, path).map_err(Into::into)) {
        let _ = fs.remove(&temp);
        return Err(e);
    }

    // 6. Solo despues de confirmar se purgan copias; un fallo aqui es inocuo.
    let backups = list_backups(path);
    let ids: Vec<u64> = backups.iter().map(|b| b.id).collect();
    let old = expired(&ids, now_ms());
    for b in backups.iter().filter(|b| old.contains(&b.id)) {
        let _ = fs.remove(&b.path);
    }
    Ok(())
}

fn write_checked(fs: &dyn VaultFs, path: &Path, data: &[u8]) -> Result<Vec<u8>> {
    fs.write_new_synced(path, data)?;
    let back = fs.read(path)?;
    if back == data { Ok(back) } else { Err(Error::Io(io::ErrorKind::InvalidData)) }
}

fn backup(fs: &dyn VaultFs, rng: &mut dyn Entropy, path: &Path, bytes: &[u8]) -> Result<()> {
    let newest = list_backups(path).first().map_or(0, |b| b.id);
    // Estrictamente creciente aunque el reloj retroceda o no avance.
    let id = now_ms().max(newest + 1);
    let target = sibling(path, |name| format!("{name}.{id}.bak"));
    let temp = temp_path(path, rng)?;
    let done = write_checked(fs, &temp, bytes).and_then(|_| fs.replace(&temp, &target).map_err(Into::into));
    if done.is_err() {
        let _ = fs.remove(&temp);
    }
    done
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}
