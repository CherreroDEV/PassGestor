#![allow(clippy::unwrap_used)]
mod device;
mod entry_types;
mod features;
mod file_format;
mod generators;
mod groups;
mod persistence;
mod vectors;

use crate::model::{Entry, EntryData, Login};
use crate::rng::Entropy;
use crate::storage::StdFs;
use crate::{Error, KdfParams, Result, Session};
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;

/// Coste minimo: solo lo acepta la compilacion de tests de este crate.
pub const CHEAP: KdfParams = KdfParams { m_cost: 32, t_cost: 1, p_cost: 4 };
pub const PASSWORD: &str = "caballo-correcto-grapa-bateria";
pub const OTHER: &str = "montaña lejana con ocho búhos";

pub fn pw(s: &str) -> SecretString {
    SecretString::from(s)
}

/// Generador determinista para tests reproducibles.
pub struct SeededRng(pub u64, u64);

impl SeededRng {
    pub fn new(seed: u64) -> Self {
        Self(seed, 0)
    }
}

impl Entropy for SeededRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        for chunk in out.chunks_mut(32) {
            self.1 += 1;
            let block = Sha256::new().chain_update(self.0.to_le_bytes()).chain_update(self.1.to_le_bytes()).finalize();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

pub struct BrokenRng;

impl Entropy for BrokenRng {
    fn fill(&mut self, _: &mut [u8]) -> Result<()> {
        Err(Error::Rng)
    }
}

pub struct Fixture {
    pub _dir: tempfile::TempDir,
    pub path: PathBuf,
}

impl Fixture {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("personal.vault");
        Self { _dir: dir, path }
    }

    pub fn create(&self) -> Session {
        Session::create(Arc::new(StdFs), &self.path, "Personal", &pw(PASSWORD), CHEAP, false).unwrap().0
    }

    pub fn open(&self, password: &str) -> Result<Session> {
        Session::open(Arc::new(StdFs), &self.path, &pw(password))
    }

    pub fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.path).unwrap()
    }
}

/// Anade una entrada con ese titulo y guarda.
pub fn add(session: &mut Session, title: &str) -> Result<()> {
    session.transact(|p| {
        let mut e = login(title);
        login_mut(&mut e).password = crate::Secret::new("pässwörd \"con\\escapes\" \u{1F511}");
        p.add(e, 1).map(drop)
    })
}

/// Entrada de inicio de sesion vacia con ese titulo.
pub fn login(title: &str) -> Entry {
    Entry::new(title, EntryData::Login(Login::default()))
}

pub fn login_mut(e: &mut Entry) -> &mut Login {
    match &mut e.data {
        EntryData::Login(l) => l,
        _ => panic!("no es un inicio de sesion"),
    }
}

pub fn login_ref(e: &Entry) -> &Login {
    match &e.data {
        EntryData::Login(l) => l,
        _ => panic!("no es un inicio de sesion"),
    }
}
