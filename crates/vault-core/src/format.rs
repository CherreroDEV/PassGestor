//! Cabecera binaria `.vault` v1: 320 bytes fijos (seccion 2 de la especificacion).
use crate::{Error, KdfParams, Result};

pub(crate) const MAGIC: [u8; 8] = *b"\x89PGV\r\n\x1a\n";
pub(crate) const VERSION: u16 = 1;
pub(crate) const PREFIX_LEN: usize = 32;
pub(crate) const SLOT_LEN: usize = 128;
/// Parte del slot que precede a la DEK envuelta y se autentica al envolverla.
pub(crate) const SLOT_AAD_LEN: usize = 72;
pub(crate) const HEADER_LEN: usize = 320;
pub(crate) const TAG_LEN: usize = 16;
/// Granularidad minima del padding.
pub(crate) const BLOCK: usize = 64 * 1024;
/// Limite de `8 + json_len`.
pub(crate) const MAX_CONTENT: usize = 64 * 1024 * 1024;
pub(crate) const MIN_FILE: usize = HEADER_LEN + BLOCK + TAG_LEN;
pub(crate) const MAX_FILE: usize = HEADER_LEN + 76 * 1024 * 1024 + TAG_LEN;

const AEAD_XCHACHA20POLY1305: u8 = 1;
const KDF_ARGON2ID: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum SlotType {
    Password = 1,
    Recovery = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Slot {
    pub kind: SlotType,
    pub params: KdfParams,
    pub salt: [u8; 32],
    pub wrap_nonce: [u8; 24],
    /// DEK cifrada (32) y tag (16).
    pub wrapped: [u8; 48],
}

impl Slot {
    /// Los 72 bytes autenticados al envolver la DEK.
    pub fn aad_bytes(&self) -> [u8; SLOT_AAD_LEN] {
        let mut b = [0; SLOT_AAD_LEN];
        b[0] = self.kind as u8;
        b[1] = KDF_ARGON2ID;
        b[4..8].copy_from_slice(&self.params.m_cost.to_le_bytes());
        b[8..12].copy_from_slice(&self.params.t_cost.to_le_bytes());
        b[12..16].copy_from_slice(&self.params.p_cost.to_le_bytes());
        b[16..48].copy_from_slice(&self.salt);
        b[48..72].copy_from_slice(&self.wrap_nonce);
        b
    }

    fn to_bytes(&self) -> [u8; SLOT_LEN] {
        let mut b = [0; SLOT_LEN];
        b[..SLOT_AAD_LEN].copy_from_slice(&self.aad_bytes());
        b[72..120].copy_from_slice(&self.wrapped);
        b
    }

    fn parse(b: &[u8; SLOT_LEN], kind: SlotType) -> Result<Self> {
        let reserved_ok = b[2..4] == [0; 2] && b[120..] == [0; 8];
        if b[0] != kind as u8 || b[1] != KDF_ARGON2ID || !reserved_ok {
            return Err(Error::MalformedHeader);
        }
        let params = KdfParams {
            m_cost: u32::from_le_bytes(take(b, 4)),
            t_cost: u32::from_le_bytes(take(b, 8)),
            p_cost: u32::from_le_bytes(take(b, 12)),
        };
        // Antes de reservar memoria: un archivo hostil no decide cuanta se usa.
        params.validate()?;
        Ok(Self { kind, params, salt: take(b, 16), wrap_nonce: take(b, 48), wrapped: take(b, 72) })
    }
}

/// `payload_nonce` y los `wrap_nonce` de cada slot son independientes: guardar
/// solo cambia el primero y deja los slots intactos.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub vault_id: [u8; 16],
    pub password: Slot,
    pub recovery: Option<Slot>,
    pub payload_nonce: [u8; 24],
    pub payload_len: u64,
}

impl Header {
    pub fn prefix(vault_id: &[u8; 16]) -> [u8; PREFIX_LEN] {
        let mut b = [0; PREFIX_LEN];
        b[..8].copy_from_slice(&MAGIC);
        b[8..10].copy_from_slice(&VERSION.to_le_bytes());
        b[10..12].copy_from_slice(&(HEADER_LEN as u16).to_le_bytes());
        b[12] = AEAD_XCHACHA20POLY1305;
        b[13] = 2;
        b[16..32].copy_from_slice(vault_id);
        b
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0; HEADER_LEN];
        b[..32].copy_from_slice(&Self::prefix(&self.vault_id));
        b[32..160].copy_from_slice(&self.password.to_bytes());
        if let Some(slot) = &self.recovery {
            b[160..288].copy_from_slice(&slot.to_bytes());
        }
        b[288..312].copy_from_slice(&self.payload_nonce);
        b[312..320].copy_from_slice(&self.payload_len.to_le_bytes());
        b
    }

    /// Valida la cabecera frente al tamano real del archivo, sin criptografia.
    pub fn parse(file: &[u8]) -> Result<Self> {
        if file.len() < MAGIC.len() || file[..8] != MAGIC {
            return Err(Error::NotAVault);
        }
        if file.len() < HEADER_LEN {
            return Err(Error::MalformedHeader);
        }
        if u16::from_le_bytes(take(file, 8)) != VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let vault_id = take(file, 16);
        if file[..32] != Self::prefix(&vault_id) {
            return Err(Error::MalformedHeader);
        }
        if file.len() < MIN_FILE || file.len() > MAX_FILE {
            return Err(Error::MalformedHeader);
        }
        let password = Slot::parse(&take(file, 32), SlotType::Password)?;
        let raw: [u8; SLOT_LEN] = take(file, 160);
        let recovery = match raw[0] {
            0 if raw == [0; SLOT_LEN] => None,
            _ => Some(Slot::parse(&raw, SlotType::Recovery)?),
        };
        let payload_len = u64::from_le_bytes(take(file, 312));
        let real = file.len() - HEADER_LEN;
        if payload_len != real as u64 || !(real - TAG_LEN).is_multiple_of(BLOCK) {
            return Err(Error::MalformedHeader);
        }
        Ok(Self { vault_id, password, recovery, payload_nonce: take(file, 288), payload_len })
    }
}

/// Copia `N` bytes desde `at`. El llamante garantiza que existen.
fn take<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&b[at..at + N]);
    out
}

/// Longitud del plaintext tras el padding; `extra` es aleatorio en `0..=3`.
pub(crate) fn padded_len(content: usize, extra: usize) -> usize {
    let block = BLOCK.max(content.next_power_of_two() / 16);
    content.div_ceil(block) * block + extra * block
}
