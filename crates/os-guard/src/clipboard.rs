//! Portapapeles protegido: sin historial, sin nube y con borrado condicionado.
use crate::wide;
use sha2::{Digest, Sha256};
use std::io;
use std::ptr::null_mut;
use std::time::Duration;
use subtle::ConstantTimeEq;
use windows_sys::Win32::Foundation::{GlobalFree, HANDLE, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock};
use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, HWND_MESSAGE};
use zeroize::{Zeroize, Zeroizing};

const CF_UNICODETEXT: u32 = 13;

/// Formatos documentados por Microsoft para excluir contenido del historial,
/// de la sincronizacion en la nube y de los monitores de portapapeles.
pub const EXCLUSION_FORMATS: [&str; 3] =
    ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"];

/// Huella con sal de lo copiado: permite reconocerlo sin conservar el secreto.
#[derive(Debug)]
pub struct Copied {
    salt: [u8; 32],
    digest: [u8; 32],
}

impl Copied {
    fn matches(&self, text: &[u16]) -> bool {
        digest(&self.salt, text).ct_eq(&self.digest).into()
    }
}

fn digest(salt: &[u8; 32], text: &[u16]) -> [u8; 32] {
    let mut hash = Sha256::new_with_prefix(salt);
    text.iter().for_each(|unit| hash.update(unit.to_le_bytes()));
    hash.finalize().into()
}

/// Portapapeles abierto por una ventana propia de vida corta. Windows exige una
/// ventana propietaria para que `SetClipboardData` funcione tras vaciarlo.
struct Clipboard {
    owner: HWND,
}

impl Clipboard {
    fn open() -> io::Result<Self> {
        let class = wide("STATIC");
        // SAFETY: clase predefinida, ventana solo de mensajes y punteros opcionales nulos.
        let owner = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                null_mut(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if owner.is_null() {
            return Err(io::Error::last_os_error());
        }
        // Otro programa puede tenerlo abierto un instante.
        for _ in 0..25 {
            // SAFETY: `owner` es una ventana valida de este hilo.
            if unsafe { OpenClipboard(owner) } != 0 {
                return Ok(Self { owner });
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let error = io::Error::last_os_error();
        // SAFETY: ventana creada arriba por este mismo hilo.
        unsafe { DestroyWindow(owner) };
        Err(error)
    }

    fn empty(&self) -> io::Result<()> {
        // SAFETY: el portapapeles esta abierto por este hilo.
        if unsafe { EmptyClipboard() } == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn set(&self, format: u32, data: &[u8]) -> io::Result<()> {
        // SAFETY: se reserva exactamente `data.len()` bytes, se escriben dentro del bloqueo y la
        // propiedad pasa al sistema solo si SetClipboardData tiene exito; si no, se borra y libera.
        unsafe {
            let memory = GlobalAlloc(GMEM_MOVEABLE, data.len());
            if memory.is_null() {
                return Err(io::Error::last_os_error());
            }
            let target = GlobalLock(memory).cast::<u8>();
            if target.is_null() {
                let error = io::Error::last_os_error();
                GlobalFree(memory);
                return Err(error);
            }
            target.copy_from_nonoverlapping(data.as_ptr(), data.len());
            GlobalUnlock(memory);
            if SetClipboardData(format, memory as HANDLE).is_null() {
                let error = io::Error::last_os_error();
                let target = GlobalLock(memory).cast::<u8>();
                if !target.is_null() {
                    std::slice::from_raw_parts_mut(target, data.len()).zeroize();
                    GlobalUnlock(memory);
                }
                GlobalFree(memory);
                return Err(error);
            }
        }
        Ok(())
    }

    fn text(&self) -> Option<Zeroizing<Vec<u16>>> {
        // SAFETY: el bloque pertenece al portapapeles y es valido mientras siga abierto;
        // la lectura se limita a GlobalSize.
        unsafe {
            let memory = GetClipboardData(CF_UNICODETEXT);
            if memory.is_null() {
                return None;
            }
            let source = GlobalLock(memory).cast::<u16>();
            if source.is_null() {
                return None;
            }
            let units = std::slice::from_raw_parts(source, GlobalSize(memory) / 2);
            let end = units.iter().position(|u| *u == 0).unwrap_or(units.len());
            let copy = Zeroizing::new(units[..end].to_vec());
            GlobalUnlock(memory);
            Some(copy)
        }
    }
}

impl Drop for Clipboard {
    fn drop(&mut self) {
        // SAFETY: abierto y creado por este mismo hilo en `open`.
        unsafe {
            CloseClipboard();
            DestroyWindow(self.owner);
        }
    }
}

/// Copia un secreto excluyendolo del historial y de la nube.
pub fn copy_secret(text: &str) -> io::Result<Copied> {
    let mut units = Zeroizing::new(Vec::with_capacity(text.len() + 1));
    units.extend(text.encode_utf16());
    let mut salt = [0; 32];
    getrandom::fill(&mut salt).map_err(|_| io::Error::other("rng"))?;
    let copied = Copied { salt, digest: digest(&salt, &units) };
    units.push(0);
    let mut bytes = Zeroizing::new(Vec::with_capacity(units.len() * 2));
    units.iter().for_each(|u| bytes.extend_from_slice(&u.to_le_bytes()));

    let clipboard = Clipboard::open()?;
    clipboard.empty()?;
    // Las exclusiones van primero: si fallan, el secreto no llega a copiarse.
    for name in EXCLUSION_FORMATS {
        // SAFETY: nombre UTF-16 terminado en cero y vivo durante la llamada.
        let format = unsafe { RegisterClipboardFormatW(wide(name).as_ptr()) };
        if format == 0 {
            return Err(io::Error::last_os_error());
        }
        clipboard.set(format, &0u32.to_le_bytes())?;
    }
    clipboard.set(CF_UNICODETEXT, &bytes)?;
    Ok(copied)
}

/// Vacia el portapapeles solo si sigue conteniendo lo copiado.
pub fn clear_if_unchanged(copied: &Copied) -> io::Result<bool> {
    let clipboard = Clipboard::open()?;
    let ours = clipboard.text().is_some_and(|t| copied.matches(&t));
    if ours {
        clipboard.empty()?;
    }
    Ok(ours)
}
