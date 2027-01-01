//! Integracion con Windows. Es el unico crate propio que contiene `unsafe`.
//!
//! El portapapeles y los eventos de sesion se anadiran en la Fase 3.
mod fs_replace;
mod memory;

pub use fs_replace::NativeFs;
pub use memory::LockedRegion;
