//! Comandos IPC. Los que derivan claves, escriben o abren dialogos se ejecutan
//! fuera del hilo principal (`async`).
mod entries;
mod hello;
mod tools;
mod vaults;

pub use entries::*;
pub use hello::*;
pub use tools::*;
pub use vaults::*;

use crate::dto::Failure;
use std::time::{SystemTime, UNIX_EPOCH};

pub type Reply<T> = Result<T, Failure>;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}
