//! Integracion con Windows. Es el unico crate propio que contiene `unsafe`.
#[cfg(windows)]
pub mod clipboard;
#[cfg(windows)]
mod foreground;
mod fs_replace;
#[cfg(windows)]
pub mod hello;
mod memory;
#[cfg(windows)]
mod process;
#[cfg(windows)]
pub mod session_events;

pub use fs_replace::NativeFs;
pub use memory::LockedRegion;
#[cfg(windows)]
pub use process::{clear_webview_overrides, harden};

#[cfg(windows)]
pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
