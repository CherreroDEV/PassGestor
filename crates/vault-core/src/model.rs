//! Contenido logico de la boveda. Los campos `Secret` nunca aparecen en listados.
use crate::rng::{self, Entropy};
use crate::{Error, Result, Secret};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::collections::HashSet;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// 1: todas las entradas eran inicios de sesion. 2: tipos discriminados en `data`.
/// 3: grupos.
pub const SCHEMA: u32 = 3;
pub const MAX_HISTORY: usize = 20;
const MAX_ENTRIES: usize = 50_000;
const MAX_ITEMS: usize = 100;
pub const MAX_GROUPS: usize = 500;
const MAX_GROUP_NAME: usize = 200;
const MAX_TEXT: usize = 4 * 1024;
const MAX_NOTES: usize = 256 * 1024;
/// Los JWT y las claves con formato propio superan con facilidad los 4 KiB.
const MAX_TOKEN: usize = 64 * 1024;
/// 31-12-9999: cabe sin perdida en las fechas de JavaScript.
const MAX_DATE: u64 = 253_402_300_799;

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
    /// El orden de la lista es el que elige el usuario.
    pub groups: Vec<Group>,
    pub entries: Vec<Entry>,
}

/// Coleccion de entradas. La pertenencia se guarda en cada entrada, asi que
/// una misma entrada puede estar en varios grupos sin duplicarse.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub id: Id,
    pub name: String,
    pub description: String,
    #[zeroize(skip)]
    pub color: GroupColor,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupColor {
    #[default]
    None,
    Red,
    Orange,
    Green,
    Teal,
    Blue,
    Purple,
    Pink,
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
    pub category: String,
    pub tags: Vec<String>,
    pub notes: Secret,
    pub favorite: bool,
    pub created_at: u64,
    pub modified_at: u64,
    pub custom: Vec<CustomField>,
    /// Grupos a los que pertenece; sin repetidos y todos existentes.
    pub groups: Vec<Id>,
    pub data: EntryData,
}

/// Tipo de entrada. Para anadir uno basta una variante nueva y subir `SCHEMA`.
///
/// Se serializa como `{"api_key": {...}}`. Una etiqueta interna obligaria a serde
/// a copiar los secretos en un buffer intermedio que no se pone a cero.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "snake_case")]
pub enum EntryData {
    Login(Login),
    ApiKey(ApiKey),
    SecureNote(SecureNote),
}

impl Default for EntryData {
    fn default() -> Self {
        Self::Login(Login::default())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Login,
    ApiKey,
    SecureNote,
}

impl EntryData {
    pub fn kind(&self) -> EntryKind {
        match self {
            Self::Login(_) => EntryKind::Login,
            Self::ApiKey(_) => EntryKind::ApiKey,
            Self::SecureNote(_) => EntryKind::SecureNote,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub username: String,
    pub password: Secret,
    #[zeroize(skip)]
    pub password_origin: PasswordOrigin,
    pub password_changed_at: u64,
    pub urls: Vec<String>,
    pub totp: Option<TotpConfig>,
    pub history: Vec<OldPassword>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ApiKey {
    pub provider: String,
    pub environment: Environment,
    /// Nombre de variable de entorno; vacio si no se usa.
    pub variable: String,
    /// Identificador publico: client ID, key ID...
    pub key_id: String,
    pub secret: Secret,
    /// Refresh token u otro token secundario; vacio si no existe.
    pub refresh_token: Secret,
    pub scopes: Vec<String>,
    /// Instante Unix a partir del cual deja de ser valida.
    pub expires_at: Option<u64>,
    pub secret_changed_at: u64,
    pub history: Vec<Rotation>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    #[default]
    Dev,
    Staging,
    Prod,
    Custom(String),
}

/// Credencial sustituida. Guarda tambien su identificador, que suele rotar con ella.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    pub key_id: String,
    pub secret: Secret,
    pub refresh_token: Secret,
    pub replaced_at: u64,
}

/// Texto multilinea (PEM, codigos de recuperacion...), conservado byte a byte.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SecureNote {
    pub content: Secret,
}

impl ApiKey {
    /// Linea `VARIABLE=secreto` lista para un archivo de entorno.
    pub fn env_line(&self) -> Result<Secret> {
        let secret = self.secret.expose();
        check(!self.variable.is_empty() && !secret.is_empty(), "variable de entorno")?;
        // Un salto de linea crearia otra asignacion o se ejecutaria al pegarlo en una terminal.
        check(!secret.contains(|c: char| c.is_control()), "secreto multilinea")?;
        let mut line = Zeroizing::new(String::with_capacity(self.variable.len() + 1 + secret.len()));
        line.push_str(&self.variable);
        line.push('=');
        line.push_str(secret);
        Ok(Secret::new(&line))
    }

    fn validate(&self) -> Result<()> {
        check(short(&self.provider) && short(&self.key_id), "texto demasiado largo")?;
        check(is_token(&self.secret) && is_token(&self.refresh_token), "token demasiado largo")?;
        check(self.scopes.len() <= MAX_ITEMS && self.scopes.iter().all(|s| short(s)), "permisos")?;
        check(self.variable.is_empty() || is_variable(&self.variable), "nombre de variable")?;
        if let Environment::Custom(name) = &self.environment {
            check(!name.trim().is_empty() && name.len() <= 64, "entorno")?;
        }
        check(self.expires_at.is_none_or(|t| t <= MAX_DATE), "caducidad")?;
        check(self.history.len() <= MAX_HISTORY, "historial")?;
        let valid = |r: &Rotation| short(&r.key_id) && is_token(&r.secret) && is_token(&r.refresh_token);
        check(self.history.iter().all(valid), "historial")
    }

    fn track_changes(&mut self, old: &Self, now: u64) {
        self.history.clone_from(&old.history);
        self.secret_changed_at = if self.secret == old.secret { old.secret_changed_at } else { now };
        let changed = self.secret != old.secret || self.refresh_token != old.refresh_token;
        if changed && !(old.secret.is_empty() && old.refresh_token.is_empty()) {
            self.history.insert(
                0,
                Rotation {
                    key_id: old.key_id.clone(),
                    secret: old.secret.clone(),
                    refresh_token: old.refresh_token.clone(),
                    replaced_at: now,
                },
            );
            self.history.truncate(MAX_HISTORY);
        }
    }
}

impl Login {
    fn validate(&self) -> Result<()> {
        check(short(&self.username), "texto demasiado largo")?;
        check(short(self.password.expose()), "contrasena demasiado larga")?;
        check(self.urls.len() <= MAX_ITEMS && self.urls.iter().all(|s| short(s)), "url")?;
        check(
            self.history.len() <= MAX_HISTORY && self.history.iter().all(|h| short(h.password.expose())),
            "historial",
        )?;
        if let PasswordOrigin::Generated { entropy_bits } = self.password_origin {
            check(entropy_bits.is_finite() && entropy_bits >= 0.0, "entropia")?;
        }
        self.totp.as_ref().map_or(Ok(()), TotpConfig::validate)
    }

    fn track_changes(&mut self, old: &Self, now: u64) {
        self.history.clone_from(&old.history);
        self.password_changed_at = old.password_changed_at;
        if self.password != old.password {
            self.password_changed_at = now;
            if !old.password.is_empty() {
                self.history.insert(0, OldPassword { password: old.password.clone(), replaced_at: now });
                self.history.truncate(MAX_HISTORY);
            }
        }
    }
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
            groups: Vec::new(),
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
        match &mut entry.data {
            EntryData::Login(l) => l.password_changed_at = now,
            EntryData::ApiKey(k) => k.secret_changed_at = now,
            EntryData::SecureNote(_) => {}
        }
        let id = entry.id;
        self.entries.push(entry);
        Ok(id)
    }

    /// Modifica una entrada. Los secretos sustituidos pasan al historial, que
    /// `edit` no puede alterar. El tipo de una entrada no cambia.
    pub fn update(&mut self, id: Id, now: u64, edit: impl FnOnce(&mut Entry)) -> Result<()> {
        let entry = self.entries.iter_mut().find(|e| e.id == id).ok_or(Error::NotFound)?;
        let mut next = entry.clone();
        edit(&mut next);
        next.id = id;
        next.created_at = entry.created_at;
        next.modified_at = now;
        match (&mut next.data, &entry.data) {
            (EntryData::Login(new), EntryData::Login(old)) => new.track_changes(old, now),
            (EntryData::ApiKey(new), EntryData::ApiKey(old)) => new.track_changes(old, now),
            (EntryData::SecureNote(_), EntryData::SecureNote(_)) => {}
            _ => return Err(Error::InvalidInput("tipo de entrada")),
        }
        *entry = next;
        Ok(())
    }

    pub fn remove(&mut self, id: Id) -> Result<()> {
        let at = self.entries.iter().position(|e| e.id == id).ok_or(Error::NotFound)?;
        self.entries.remove(at);
        Ok(())
    }

    /// Crea un grupo al final de la lista.
    pub fn add_group(&mut self, name: &str, description: &str, color: GroupColor) -> Result<Id> {
        let id = Id::random()?;
        let name = self.group_name(name, None)?;
        self.groups.push(Group { id, name, description: description.trim().to_owned(), color });
        Ok(id)
    }

    pub fn update_group(&mut self, id: Id, name: &str, description: &str, color: GroupColor) -> Result<()> {
        let name = self.group_name(name, Some(id))?;
        let group = self.groups.iter_mut().find(|g| g.id == id).ok_or(Error::NotFound)?;
        group.name = name;
        description.trim().clone_into(&mut group.description);
        group.color = color;
        Ok(())
    }

    /// Elimina el grupo y su asociacion. Las entradas se conservan siempre.
    pub fn remove_group(&mut self, id: Id) -> Result<()> {
        let at = self.groups.iter().position(|g| g.id == id).ok_or(Error::NotFound)?;
        self.groups.remove(at);
        self.entries.iter_mut().for_each(|e| e.groups.retain(|g| *g != id));
        Ok(())
    }

    /// `order` debe contener todos los grupos exactamente una vez.
    pub fn reorder_groups(&mut self, order: &[Id]) -> Result<()> {
        let bad = Error::InvalidInput("orden de grupos");
        if order.len() != self.groups.len() || has_duplicates(order) {
            return Err(bad);
        }
        let position = |g: &Group| order.iter().position(|id| *id == g.id);
        if self.groups.iter().any(|g| position(g).is_none()) {
            return Err(bad);
        }
        self.groups.sort_by_key(position);
        Ok(())
    }

    /// Sustituye los grupos de una entrada. Organizar no cuenta como modificarla.
    pub fn set_entry_groups(&mut self, id: Id, groups: Vec<Id>) -> Result<()> {
        let entry = self.entries.iter_mut().find(|e| e.id == id).ok_or(Error::NotFound)?;
        entry.groups = groups;
        Ok(())
    }

    fn group_name(&self, name: &str, own: Option<Id>) -> Result<String> {
        let name = name.trim();
        check(!name.is_empty() && name.len() <= MAX_GROUP_NAME, "nombre del grupo")?;
        let same = |g: &Group| Some(g.id) != own && g.name.to_lowercase() == name.to_lowercase();
        check(!self.groups.iter().any(same), "ya existe un grupo con ese nombre")?;
        Ok(name.to_owned())
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let s = &self.security;
        check((30..=3600).contains(&s.autolock_secs), "bloqueo automatico")?;
        check((5..=120).contains(&s.clipboard_secs), "tiempo de portapapeles")?;
        check(self.name.len() <= MAX_TEXT, "nombre")?;
        check(self.entries.len() <= MAX_ENTRIES, "numero de entradas")?;
        let ids: Vec<Id> = self.entries.iter().map(|e| e.id).collect();
        check(!has_duplicates(&ids), "id duplicado")?;
        check(self.groups.len() <= MAX_GROUPS, "numero de grupos")?;
        let groups: Vec<Id> = self.groups.iter().map(|g| g.id).collect();
        check(!has_duplicates(&groups), "id duplicado")?;
        let named = |g: &Group| !g.name.trim().is_empty() && g.name.len() <= MAX_GROUP_NAME && short(&g.description);
        check(self.groups.iter().all(named), "grupo")?;
        let known: HashSet<Id> = groups.into_iter().collect();
        let linked = |e: &Entry| !has_duplicates(&e.groups) && e.groups.iter().all(|g| known.contains(g));
        check(self.entries.iter().all(linked), "grupos de la entrada")?;
        self.entries.iter().try_for_each(Entry::validate)
    }
}

impl Entry {
    pub fn new(title: &str, data: EntryData) -> Self {
        let mut entry = Self::default();
        title.clone_into(&mut entry.title);
        entry.data = data;
        entry
    }

    fn validate(&self) -> Result<()> {
        check(short(&self.title) && short(&self.category), "texto demasiado largo")?;
        check(self.notes.expose().len() <= MAX_NOTES, "notas demasiado largas")?;
        check(self.tags.len() <= MAX_ITEMS && self.tags.iter().all(|s| short(s)), "etiquetas")?;
        check(self.custom.len() <= MAX_ITEMS, "campos personalizados")?;
        check(
            self.custom.iter().all(|c| short(&c.label) && c.value.expose().len() <= MAX_NOTES),
            "campo personalizado",
        )?;
        match &self.data {
            EntryData::Login(l) => l.validate(),
            EntryData::ApiKey(k) => k.validate(),
            EntryData::SecureNote(n) => check(n.content.expose().len() <= MAX_NOTES, "nota demasiado larga"),
        }
    }
}

fn has_duplicates(ids: &[Id]) -> bool {
    let mut seen = HashSet::new();
    !ids.iter().all(|id| seen.insert(*id))
}

fn short(s: &str) -> bool {
    s.len() <= MAX_TEXT
}

fn is_token(s: &Secret) -> bool {
    s.expose().len() <= MAX_TOKEN
}

/// Nombre portable segun POSIX: letras, digitos y `_`, sin empezar por digito.
fn is_variable(s: &str) -> bool {
    s.len() <= 256
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn check(ok: bool, what: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::InvalidInput(what)) }
}
