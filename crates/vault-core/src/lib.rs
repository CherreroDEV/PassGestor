//! Nucleo de PassGestor: formato de boveda, cifrado, generador y auditoria.
//!
//! No depende de Tauri ni de la API de Windows y no contiene `unsafe`.
//! La especificacion normativa es `docs/FASE-1-ESPECIFICACION.md`.
#![forbid(unsafe_code)]

mod crypto;
mod error;
mod format;
pub mod generator;
pub mod health;
pub mod import;
mod migrate;
pub mod model;
mod rng;
pub mod search;
mod secret;
pub mod storage;
pub mod strength;
pub mod totp;
mod vault;

pub use crypto::{DeviceWrap, KdfParams};
pub use error::{Error, Result};
pub use secret::{Key32, RecoveryKey, Secret};
pub use vault::{Session, restore_backup};

#[cfg(test)]
mod tests;
