use crate::rng::Entropy;
use crate::{Error, Result};
use data_encoding::{Encoding, Specification};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::LazyLock;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Clave simetrica de 256 bits. Vive en el heap para que su direccion sea
/// estable y se pueda bloquear en RAM; se pone a cero al destruirse.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Key32(Box<[u8; 32]>);

impl Key32 {
    pub(crate) fn zeroed() -> Self {
        Self(Box::new([0; 32]))
    }

    pub(crate) fn random(rng: &mut dyn Entropy) -> Result<Self> {
        let mut key = Self::zeroed();
        rng.fill(key.0.as_mut_slice())?;
        Ok(key)
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }

    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }

    /// Region que `os-guard` puede fijar en RAM.
    pub fn memory_region(&self) -> (*const u8, usize) {
        (self.0.as_ptr(), self.0.len())
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key32([REDACTED])")
    }
}

/// Texto secreto serializable dentro del payload cifrado.
#[derive(Clone, Default)]
pub struct Secret(SecretString);

impl Secret {
    pub fn new(text: &str) -> Self {
        // `to_owned` reserva el tamano exacto: la conversion no reubica ni deja copias.
        Self(SecretString::from(text.to_owned()))
    }

    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }

    pub fn is_empty(&self) -> bool {
        self.expose().is_empty()
    }
}

impl Zeroize for Secret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for Secret {}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.expose().as_bytes().ct_eq(other.expose().as_bytes()).into()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl de::Visitor<'_> for Visitor {
            type Value = Secret;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("una cadena")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Secret, E> {
                Ok(Secret::new(v))
            }
            fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Secret, E> {
                Ok(Secret::new(&Zeroizing::new(v)))
            }
        }
        d.deserialize_str(Visitor)
    }
}

const CROCKFORD: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
static BASE32: LazyLock<Encoding> = LazyLock::new(|| {
    let mut spec = Specification::new();
    spec.symbols.push_str(CROCKFORD);
    spec.encoding().expect("alfabeto Crockford valido")
});

/// Clave de recuperacion de 160 bits. Solo se muestra una vez.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey([u8; 20]);

impl RecoveryKey {
    pub(crate) fn random(rng: &mut dyn Entropy) -> Result<Self> {
        let mut key = Self([0; 20]);
        rng.fill(&mut key.0)?;
        Ok(key)
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Cuatro simbolos de control: detectan errores al copiarla a mano.
    fn checksum(&self) -> [u8; 4] {
        let hash = Sha256::new().chain_update(b"PassGestor/v1/recovery-check").chain_update(self.0).finalize();
        let bits = u32::from_be_bytes([0, hash[0], hash[1], hash[2]]) >> 4;
        [15, 10, 5, 0].map(|shift| CROCKFORD.as_bytes()[(bits >> shift) as usize & 31])
    }

    /// Nueve grupos de cuatro simbolos separados por guiones.
    pub fn to_text(&self) -> Secret {
        let mut raw = Zeroizing::new([0u8; 36]);
        BASE32.encode_mut(&self.0, &mut raw[..32]);
        raw[32..].copy_from_slice(&self.checksum());
        let mut text = Zeroizing::new(String::with_capacity(44));
        for (i, b) in raw.iter().enumerate() {
            if i > 0 && i % 4 == 0 {
                text.push('-');
            }
            text.push(char::from(*b));
        }
        Secret::new(&text)
    }

    /// Acepta minusculas, espacios, guiones y las confusiones `O`/`0`, `I`/`L`/`1`.
    pub fn parse(text: &str) -> Result<Self> {
        let mut raw = Zeroizing::new([0u8; 36]);
        let mut len = 0;
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            if len == raw.len() || !c.is_ascii() {
                return Err(Error::InvalidRecoveryKey);
            }
            raw[len] = c as u8;
            len += 1;
        }
        if len != raw.len() {
            return Err(Error::InvalidRecoveryKey);
        }
        let mut key = Self([0; 20]);
        BASE32.decode_mut(&raw[..32], &mut key.0).map_err(|_| Error::InvalidRecoveryKey)?;
        if raw[32..] != key.checksum() {
            return Err(Error::InvalidRecoveryKey);
        }
        Ok(key)
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey([REDACTED])")
    }
}
