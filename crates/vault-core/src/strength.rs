//! Estimacion de fortaleza con `zxcvbn`. Es una heuristica: para contrasenas
//! generadas por la app se usa la entropia exacta del generador.
use crate::{Error, Result};
use secrecy::{ExposeSecret, SecretString};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Strength {
    /// De 0 (trivial) a 4 (fuerte).
    pub score: u8,
    pub estimated_bits: f64,
}

pub fn estimate(text: &str) -> Strength {
    let e = zxcvbn::zxcvbn(text, &[]);
    Strength { score: u8::from(e.score()), estimated_bits: e.guesses_log10() * std::f64::consts::LOG2_10 }
}

/// UTF-8 en forma NFC: la misma contrasena produce los mismos bytes aunque el
/// teclado componga los acentos de otra manera.
pub(crate) fn normalize(password: &SecretString) -> Result<Zeroizing<String>> {
    let raw = password.expose_secret();
    if raw.len() > 1024 {
        return Err(Error::InvalidInput("contrasena demasiado larga"));
    }
    // NFC no supera 3 veces el tamano UTF-8 original: sin reubicaciones.
    let mut out = Zeroizing::new(String::with_capacity(raw.len() * 3));
    out.extend(raw.nfc());
    Ok(out)
}

/// Requisitos de una contrasena maestra nueva.
pub fn check_master(password: &SecretString) -> Result<()> {
    let text = normalize(password)?;
    if text.chars().count() < 12 || estimate(&text).score < 3 {
        return Err(Error::WeakPassword);
    }
    Ok(())
}
