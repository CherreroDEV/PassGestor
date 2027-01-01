//! Generadores con entropia exacta. Todo el azar procede de `SysRng`.
mod passphrase;
mod password;

pub use passphrase::{Language, PassphraseOptions, passphrase, passphrase_entropy, words};
pub use password::{PasswordOptions, password, password_entropy};

#[cfg(test)]
pub(crate) use passphrase::passphrase_with;
#[cfg(test)]
pub(crate) use password::{entropy_for, password_with};

use crate::Secret;

#[derive(Debug)]
pub struct Generated {
    pub value: Secret,
    pub entropy_bits: f64,
}
