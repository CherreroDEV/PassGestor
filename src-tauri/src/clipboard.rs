//! Copia temporal: cada copia nueva sustituye el temporizador de la anterior.
use crate::state::lock;
use std::sync::Mutex;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};

#[derive(Default)]
pub struct Clipboard {
    current: Mutex<(u64, Option<backend::Copied>)>,
}

impl Clipboard {
    fn put(&self, text: &str) -> std::io::Result<u64> {
        let mut current = lock(&self.current);
        let copied = backend::copy_secret(text)?;
        *current = (current.0 + 1, Some(copied));
        Ok(current.0)
    }

    /// Borra lo copiado si sigue ahi. `only` limita el borrado a una copia concreta.
    pub fn clear(&self, only: Option<u64>) -> bool {
        let mut current = lock(&self.current);
        if only.is_some_and(|n| n != current.0) {
            return false;
        }
        current.1.take().is_some_and(|c| backend::clear_if_unchanged(&c).unwrap_or(false))
    }
}

pub fn copy(app: &AppHandle, text: &str, seconds: u32) -> std::io::Result<()> {
    let ticket = app.state::<crate::state::App>().clipboard.put(text)?;
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(seconds.into()));
        if app.state::<crate::state::App>().clipboard.clear(Some(ticket)) {
            let _ = app.emit("clipboard-cleared", ());
        }
    });
    Ok(())
}

#[cfg(not(feature = "e2e"))]
use os_guard::clipboard as backend;

/// En la prueba de extremo a extremo, el "portapapeles" es un archivo: no se
/// toca el del usuario. El real se prueba en `os-guard`.
#[cfg(feature = "e2e")]
mod backend {
    use std::io;
    pub struct Copied(String);
    fn file() -> std::path::PathBuf {
        crate::dialogs::e2e_folder().join("clipboard.txt")
    }
    pub fn copy_secret(text: &str) -> io::Result<Copied> {
        std::fs::write(file(), text)?;
        Ok(Copied(text.to_owned()))
    }
    pub fn clear_if_unchanged(c: &Copied) -> io::Result<bool> {
        let ours = std::fs::read_to_string(file())? == c.0;
        if ours {
            std::fs::write(file(), "")?;
        }
        Ok(ours)
    }
}
