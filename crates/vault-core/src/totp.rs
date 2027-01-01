//! TOTP (RFC 6238) sobre HMAC de RustCrypto. Solo el contador y el truncado
//! de la RFC 4226 son codigo propio.
use crate::model::{TotpAlgorithm, TotpConfig};
use crate::{Error, Result, Secret};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

#[derive(Debug)]
pub struct TotpCode {
    pub code: Secret,
    /// Segundos hasta el siguiente codigo.
    pub remaining: u32,
    pub period: u32,
}

impl TotpConfig {
    /// Acepta Base32 con espacios, guiones, minusculas y relleno, o una URI `otpauth://`.
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        let mut config = Self { secret: Secret::default(), algorithm: TotpAlgorithm::Sha1, digits: 6, period: 30 };
        let is_uri = text.get(..10).is_some_and(|s| s.eq_ignore_ascii_case("otpauth://"));
        if !is_uri {
            config.secret = clean_secret(text)?;
        } else {
            let bad = || Error::InvalidInput("uri otpauth");
            if !text.get(10..15).is_some_and(|s| s.eq_ignore_ascii_case("totp/")) {
                return Err(bad());
            }
            let query = text.split_once('?').ok_or_else(bad)?.1;
            for pair in query.split('&') {
                let (key, value) = pair.split_once('=').ok_or_else(bad)?;
                match key.to_ascii_lowercase().as_str() {
                    "secret" => config.secret = clean_secret(&value.replace("%3D", "").replace("%3d", ""))?,
                    "digits" => config.digits = value.parse().map_err(|_| bad())?,
                    "period" => config.period = value.parse().map_err(|_| bad())?,
                    "algorithm" => {
                        config.algorithm = match value.to_ascii_uppercase().as_str() {
                            "SHA1" => TotpAlgorithm::Sha1,
                            "SHA256" => TotpAlgorithm::Sha256,
                            "SHA512" => TotpAlgorithm::Sha512,
                            _ => return Err(bad()),
                        }
                    }
                    _ => {}
                }
            }
        }
        config.validate()?;
        Ok(config)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let bad = Error::InvalidInput("configuracion totp");
        if !(6..=8).contains(&self.digits) || !(1..=300).contains(&self.period) {
            return Err(bad);
        }
        if self.key()?.is_empty() { Err(bad) } else { Ok(()) }
    }

    /// Secretos de menos de 128 bits incumplen la RFC 4226, aunque son habituales.
    pub fn is_short(&self) -> bool {
        self.key().is_ok_and(|k| k.len() < 16)
    }

    pub fn code_at(&self, unix_secs: u64) -> Result<TotpCode> {
        self.validate()?;
        let period = u64::from(self.period);
        let code = hotp(&self.key()?, unix_secs / period, self.algorithm, self.digits)?;
        let remaining = (period - unix_secs % period) as u32;
        Ok(TotpCode { code, remaining, period: self.period })
    }

    fn key(&self) -> Result<Zeroizing<Vec<u8>>> {
        BASE32_NOPAD
            .decode(self.secret.expose().as_bytes())
            .map(Zeroizing::new)
            .map_err(|_| Error::InvalidInput("secreto totp"))
    }
}

fn clean_secret(text: &str) -> Result<Secret> {
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    for c in text.chars().filter(|c| !matches!(c, ' ' | '-' | '=')) {
        if !c.is_ascii_alphanumeric() {
            return Err(Error::InvalidInput("secreto totp"));
        }
        out.push(c.to_ascii_uppercase());
    }
    Ok(Secret::new(&out))
}

pub(crate) fn hotp(key: &[u8], counter: u64, algorithm: TotpAlgorithm, digits: u8) -> Result<Secret> {
    fn mac<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut m = <M as KeyInit>::new_from_slice(key).map_err(|_| Error::Crypto)?;
        m.update(msg);
        Ok(Zeroizing::new(m.finalize().into_bytes().to_vec()))
    }
    let msg = counter.to_be_bytes();
    let hash = match algorithm {
        TotpAlgorithm::Sha1 => mac::<Hmac<Sha1>>(key, &msg),
        TotpAlgorithm::Sha256 => mac::<Hmac<Sha256>>(key, &msg),
        TotpAlgorithm::Sha512 => mac::<Hmac<Sha512>>(key, &msg),
    }?;
    let at = usize::from(hash[hash.len() - 1] & 0x0f);
    let bin = u32::from_be_bytes([hash[at] & 0x7f, hash[at + 1], hash[at + 2], hash[at + 3]]);
    let code = bin % 10u32.pow(u32::from(digits));
    Ok(Secret::new(&Zeroizing::new(format!("{code:0width$}", width = usize::from(digits)))))
}
