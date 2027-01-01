use std::io;
use std::path::Path;
use vault_core::storage::VaultFs;

/// Disco con las garantias de Windows: renombrado con `WRITE_THROUGH` y
/// rechazo de unidades de red.
pub struct NativeFs;

#[cfg(not(windows))]
impl VaultFs for NativeFs {}

#[cfg(windows)]
impl VaultFs for NativeFs {
    fn check_location(&self, path: &Path) -> vault_core::Result<()> {
        use std::path::{Component, Prefix};
        use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
        const DRIVE_REMOTE: u32 = 4;

        vault_core::storage::reject_unc(path)?;
        let absolute = std::path::absolute(path)?;
        vault_core::storage::reject_unc(&absolute)?;
        if let Some(Component::Prefix(p)) = absolute.components().next()
            && let Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) = p.kind()
        {
            let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
            // SAFETY: `root` es una cadena UTF-16 terminada en cero y viva durante la llamada.
            if unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_REMOTE {
                return Err(vault_core::Error::NetworkLocation);
            }
        }
        Ok(())
    }

    fn replace(&self, from: &Path, to: &Path) -> io::Result<()> {
        use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW};
        let (from, to) = (wide(from)?, wide(to)?);
        // SAFETY: ambas cadenas UTF-16 terminan en cero y viven durante la llamada.
        let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

#[cfg(windows)]
fn wide(path: &Path) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let mut text: Vec<u16> = path.as_os_str().encode_wide().collect();
    if text.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    text.push(0);
    Ok(text)
}
