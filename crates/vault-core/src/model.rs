//! Contenido logico de la boveda. Los campos `Secret` nunca aparecen en listados.
use crate::rng::{self, Entropy};
use crate::{Error, Result, Secret};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const SCHEMA: u32 = 1;
pub const MAX_HISTORY: usize = 20;
const MAX_ENTRIES: usize = 50_000;
const MAX_ITEMS: usize = 100;
const MAX_TEXT: usize = 4 * 1024;
const MAX_NOTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Zeroize)]
pub struct Id([u8; 16]);

impl Id {
    pub fn random() -> Result<Self> {
        Self::random_with(&mut getrandom::SysRng)
    }

    pub(crate) fn random_with(rng: &mut dyn Entropy) -> Result<Self> {
        Ok(Self(rng::array(rng)?))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let raw = HEXLOWER.decode(text.as_bytes()).map_err(|_| Error::InvalidInput("id"))?;
        raw.try_into().map(Self).map_err(|_| Error::InvalidInput("id"))
    }
}

impl std::fmt::Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&HEXLOWER.encode(&self.0))
    }
}

impl Serialize for Id {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?).map_err(|_| de::Error::custom("id no valido"))
    }
}

// `deny_unknown_fields`: es preferible no abrir a perder datos en silencio al guardar.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub schema: u32,
    /// Crece en cada guardado; permite avisar si alguien repone una version antigua.
    pub revision: u64,
    pub name: String,
    pub created_at: u64,
    pub modified_at: u64,
    pub security: Security,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct Security {
    pub autolock_secs: u32,
    pub clipboard_secs: u32,
    pub lock_on_minimize: bool,
    pub block_capture: bool,
}

impl Default for Security {
    fn default() -> Self {
        Self { autolock_secs: 300, clipboard_secs: 20, lock_on_minimize: true, block_capture: true }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: Id,
    pub title: String,
    pub username: String,
    pub password: Secret,
    #[zeroize(skip)]
    pub password_origin: PasswordOrigin,
    pub password_changed_at: u64,
    pub urls: Vec<String>,
    pub category: String,
    pub tags: Vec<String>,
    pub notes: Secret,
    pub favorite: bool,
    pub created_at: u64,
    pub modified_at: u64,
    pub totp: Option<TotpConfig>,
    pub custom: Vec<CustomField>,
    pub history: Vec<OldPassword>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PasswordOrigin {
    Generated {
        entropy_bits: f64,
    },
    #[default]
    Manual,
    Imported,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct TotpConfig {
    /// Base32 sin separadores.
    pub secret: Secret,
    #[zeroize(skip)]
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CustomField {
    pub id: Id,
    pub label: String,
    pub value: Secret,
    pub hidden: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct OldPassword {
    pub password: Secret,
    pub replaced_at: u64,
}

impl Payload {
    pub(crate) fn new(name: &str, now: u64) -> Self {
        Self {
            schema: SCHEMA,
            revision: 0,
            name: name.to_owned(),
            created_at: now,
            modified_at: now,
            security: Security::default(),
            entries: Vec::new(),
        }
    }

    pub fn entry(&self, id: Id) -> Result<&Entry> {
        self.entries.iter().find(|e| e.id == id).ok_or(Error::NotFound)
    }

    /// Anade una entrada con id y fechas nuevas.
    pub fn add(&mut self, mut entry: Entry, now: u64) -> Result<Id> {
        entry.id = Id::random()?;
        entry.created_at = now;
        entry.modified_at = now;
        entry.password_changed_at = now;
        let id = entry.id;
        self.entries.push(entry);
        Ok(id)
    }

    /// Modifica una entrada. Si cambia la contrasena, la anterior pasa al historial.
    pub fn update(&mut self, id: Id, now: u64, edit: impl FnOnce(&mut Entry)) -> Result<()> {
        let entry = self.entries.iter_mut().find(|e| e.id == id).ok_or(Error::NotFound)?;
        let old = entry.password.clone();
        let (created, changed) = (entry.created_at, entry.password_changed_at);
        edit(entry);
        entry.id = id;
        entry.created_at = created;
        entry.modified_at = now;
        entry.password_changed_at = changed;
        if entry.password != old {
            entry.password_changed_at = now;
            if !old.is_empty() {
                entry.history.insert(0, OldPassword { password: old, replaced_at: now });
                entry.history.truncate(MAX_HISTORY);
            }
        }
        Ok(())
    }

    pub fn remove(&mut self, id: Id) -> Result<()> {
        let at = self.entries.iter().position(|e| e.id == id).ok_or(Error::NotFound)?;
        self.entries.remove(at);
        Ok(())
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let s = &self.security;
        check((30..=3600).contains(&s.autolock_secs), "bloqueo automatico")?;
        check((5..=120).contains(&s.clipboard_secs), "tiempo de portapapeles")?;
        check(self.name.len() <= MAX_TEXT, "nombre")?;
        check(self.entries.len() <= MAX_ENTRIES, "numero de entradas")?;
        let mut ids: Vec<Id> = self.entries.iter().map(|e| e.id).collect();
        ids.sort_unstable();
        check(ids.windows(2).all(|w| w[0] != w[1]), "id duplicado")?;
        self.entries.iter().try_for_each(Entry::validate)
    }
}

impl Entry {
    pub(crate) fn imported(title: &str) -> Self {
        let mut entry = Self::default();
        title.clone_into(&mut entry.title);
        entry.password_origin = PasswordOrigin::Imported;
        entry
    }

    fn validate(&self) -> Result<()> {
        let short = |s: &str| s.len() <= MAX_TEXT;
        check([&self.title, &self.username, &self.category].iter().all(|s| short(s)), "texto demasiado largo")?;
        check(short(self.password.expose()), "contrasena demasiado larga")?;
        check(self.notes.expose().len() <= MAX_NOTES, "notas demasiado largas")?;
        check(self.urls.len() <= MAX_ITEMS && self.urls.iter().all(|s| short(s)), "url")?;
        check(self.tags.len() <= MAX_ITEMS && self.tags.iter().all(|s| short(s)), "etiquetas")?;
        check(self.custom.len() <= MAX_ITEMS, "campos personalizados")?;
        check(
            self.custom.iter().all(|c| short(&c.label) && c.value.expose().len() <= MAX_NOTES),
            "campo personalizado",
        )?;
        check(
            self.history.len() <= MAX_HISTORY && self.history.iter().all(|h| short(h.password.expose())),
            "historial",
        )?;
        if let PasswordOrigin::Generated { entropy_bits } = self.password_origin {
            check(entropy_bits.is_finite() && entropy_bits >= 0.0, "entropia")?;
        }
        self.totp.as_ref().map_or(Ok(()), TotpConfig::validate)
    }
}

fn check(ok: bool, what: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::InvalidInput(what)) }
}
