//! Argon2id, envoltura de la DEK y cifrado del payload. Solo compone
//! primitivas de RustCrypto; aqui no se implementa ninguna.
use crate::format::{HEADER_LEN, Header, PREFIX_LEN, SLOT_AAD_LEN, Slot, SlotType, TAG_LEN};
use crate::rng::{self, Entropy};
use crate::{Error, Key32, Result};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memoria en KiB.
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { m_cost: 128 * 1024, t_cost: 3, p_cost: 4 }
    }
}

pub(crate) struct Limits {
    pub m: std::ops::RangeInclusive<u32>,
    pub t: std::ops::RangeInclusive<u32>,
    pub p: std::ops::RangeInclusive<u32>,
}

pub(crate) const PRODUCTION_LIMITS: Limits = Limits { m: 65_536..=1_048_576, t: 3..=16, p: 1..=8 };

#[cfg(not(test))]
const LIMITS: Limits = PRODUCTION_LIMITS;
/// Solo los tests unitarios de este crate pueden usar parametros baratos.
#[cfg(test)]
const LIMITS: Limits = Limits { m: 32..=1024, t: 1..=16, p: 1..=4 };

impl KdfParams {
    pub(crate) fn validate(&self) -> Result<()> {
        self.validate_with(&LIMITS)
    }

    pub(crate) fn validate_with(&self, l: &Limits) -> Result<()> {
        let ok = l.m.contains(&self.m_cost) && l.t.contains(&self.t_cost) && l.p.contains(&self.p_cost);
        if ok { Ok(()) } else { Err(Error::KdfParamsOutOfRange) }
    }
}

/// Matriz de trabajo de Argon2, puesta a cero al destruirse.
struct WorkArea(Vec<Block>);

impl Drop for WorkArea {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(Zeroize::zeroize);
    }
}

pub(crate) fn derive_kek(secret: &[u8], salt: &[u8; 32], params: KdfParams) -> Result<Key32> {
    params.validate()?;
    let p =
        Params::new(params.m_cost, params.t_cost, params.p_cost, Some(32)).map_err(|_| Error::KdfParamsOutOfRange)?;
    let count = p.block_count();
    let mut blocks = Vec::new();
    blocks.try_reserve_exact(count).map_err(|_| Error::OutOfMemory)?;
    blocks.resize(count, Block::new());
    let mut area = WorkArea(blocks);
    let mut kek = Key32::zeroed();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
        .hash_password_into_with_memory(secret, salt, kek.bytes_mut(), area.0.as_mut_slice())
        .map_err(|_| Error::Crypto)?;
    Ok(kek)
}

/// Etiqueta de dominio rellenada con ceros hasta 24 bytes.
fn context(label: &str) -> [u8; 24] {
    let mut c = [0; 24];
    c[..label.len()].copy_from_slice(label.as_bytes());
    c
}

fn wrap_aad(vault_id: &[u8; 16], slot: &Slot) -> [u8; 24 + PREFIX_LEN + SLOT_AAD_LEN] {
    let mut aad = [0; 24 + PREFIX_LEN + SLOT_AAD_LEN];
    aad[..24].copy_from_slice(&context("PassGestor/v1/dek-wrap"));
    aad[24..56].copy_from_slice(&Header::prefix(vault_id));
    aad[56..].copy_from_slice(&slot.aad_bytes());
    aad
}

fn payload_aad(header: &[u8; HEADER_LEN]) -> [u8; 24 + HEADER_LEN] {
    let mut aad = [0; 24 + HEADER_LEN];
    aad[..24].copy_from_slice(&context("PassGestor/v1/payload"));
    aad[24..].copy_from_slice(header);
    aad
}

fn cipher(key: &Key32) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.bytes().into())
}

/// Envuelve la DEK con una KEK derivada de `secret`. Salt y nonce son nuevos
/// en cada llamada; la KEK se destruye al salir.
pub(crate) fn wrap_dek(
    rng: &mut dyn Entropy,
    vault_id: &[u8; 16],
    kind: SlotType,
    secret: &[u8],
    params: KdfParams,
    dek: &Key32,
) -> Result<Slot> {
    let mut slot = Slot { kind, params, salt: rng::array(rng)?, wrap_nonce: rng::array(rng)?, wrapped: [0; 48] };
    let kek = derive_kek(secret, &slot.salt, params)?;
    let aad = wrap_aad(vault_id, &slot);
    let mut buf = Key32::zeroed();
    buf.bytes_mut().copy_from_slice(dek.bytes());
    let tag = cipher(&kek)
        .encrypt_inout_detached(&XNonce::from(slot.wrap_nonce), &aad, buf.bytes_mut().as_mut_slice().into())
        .map_err(|_| Error::Crypto)?;
    slot.wrapped[..32].copy_from_slice(buf.bytes());
    slot.wrapped[32..].copy_from_slice(&tag);
    Ok(slot)
}

pub(crate) fn unwrap_dek(vault_id: &[u8; 16], slot: &Slot, secret: &[u8]) -> Result<Key32> {
    let kek = derive_kek(secret, &slot.salt, slot.params)?;
    let aad = wrap_aad(vault_id, slot);
    let (data, tag) = slot.wrapped.split_at(32);
    let mut dek = Key32::zeroed();
    dek.bytes_mut().copy_from_slice(data);
    cipher(&kek)
        .decrypt_inout_detached(
            &XNonce::from(slot.wrap_nonce),
            &aad,
            dek.bytes_mut().as_mut_slice().into(),
            &tag_from(tag)?,
        )
        .map_err(|_| Error::UnlockFailed)?;
    Ok(dek)
}

/// DEK envuelta con una clave propia de un equipo. Vive fuera de la boveda: no
/// forma parte del formato `.vault` ni sirve sin el secreto de ese equipo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceWrap {
    pub vault_id: [u8; 16],
    nonce: [u8; 24],
    wrapped: [u8; 32],
    tag: [u8; TAG_LEN],
}

/// El secreto del equipo (una firma RSA) tiene entropia de sobra pero no es una
/// clave uniforme: HKDF la extrae. No hace falta Argon2id.
fn device_key(secret: &[u8], vault_id: &[u8; 16]) -> Result<Key32> {
    if secret.len() < 32 {
        return Err(Error::Crypto);
    }
    let mut key = Key32::zeroed();
    hkdf::Hkdf::<sha2::Sha256>::new(Some(b"PassGestor/v1/device-key"), secret)
        .expand(vault_id, key.bytes_mut())
        .map_err(|_| Error::Crypto)?;
    Ok(key)
}

fn device_aad(vault_id: &[u8; 16]) -> [u8; 40] {
    let mut aad = [0; 40];
    aad[..24].copy_from_slice(&context("PassGestor/v1/device"));
    aad[24..].copy_from_slice(vault_id);
    aad
}

pub(crate) fn wrap_for_device(
    rng: &mut dyn Entropy,
    vault_id: &[u8; 16],
    secret: &[u8],
    dek: &Key32,
) -> Result<DeviceWrap> {
    let nonce = rng::array(rng)?;
    let mut buf = Key32::zeroed();
    buf.bytes_mut().copy_from_slice(dek.bytes());
    let tag = cipher(&device_key(secret, vault_id)?)
        .encrypt_inout_detached(&XNonce::from(nonce), &device_aad(vault_id), buf.bytes_mut().as_mut_slice().into())
        .map_err(|_| Error::Crypto)?;
    Ok(DeviceWrap { vault_id: *vault_id, nonce, wrapped: *buf.bytes(), tag: tag.into() })
}

pub(crate) fn unwrap_for_device(wrap: &DeviceWrap, secret: &[u8]) -> Result<Key32> {
    let mut dek = Key32::zeroed();
    dek.bytes_mut().copy_from_slice(&wrap.wrapped);
    cipher(&device_key(secret, &wrap.vault_id)?)
        .decrypt_inout_detached(
            &XNonce::from(wrap.nonce),
            &device_aad(&wrap.vault_id),
            dek.bytes_mut().as_mut_slice().into(),
            &Tag::from(wrap.tag),
        )
        .map_err(|_| Error::StaleDeviceKey)?;
    Ok(dek)
}

/// Cifra `data` en el sitio con toda la cabecera como AAD.
pub(crate) fn seal_payload(
    dek: &Key32,
    nonce: &[u8; 24],
    header: &[u8; HEADER_LEN],
    data: &mut [u8],
) -> Result<[u8; TAG_LEN]> {
    cipher(dek)
        .encrypt_inout_detached(&XNonce::from(*nonce), &payload_aad(header), data.into())
        .map(Into::into)
        .map_err(|_| Error::Crypto)
}

pub(crate) fn open_payload(
    dek: &Key32,
    nonce: &[u8; 24],
    header: &[u8; HEADER_LEN],
    data: &mut [u8],
    tag: &[u8],
) -> Result<()> {
    cipher(dek)
        .decrypt_inout_detached(&XNonce::from(*nonce), &payload_aad(header), data.into(), &tag_from(tag)?)
        .map_err(|_| Error::Tampered)
}

fn tag_from(bytes: &[u8]) -> Result<Tag> {
    <[u8; TAG_LEN]>::try_from(bytes).map(Tag::from).map_err(|_| Error::Crypto)
}
