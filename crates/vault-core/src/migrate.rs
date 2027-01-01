//! Lectura de esquemas anteriores del contenido. La boveda se reescribe con el
//! esquema actual en el siguiente guardado; la copia `.bak` conserva el original.
use crate::model::{
    CustomField, Entry, EntryData, Id, Login, OldPassword, PasswordOrigin, Payload, SCHEMA, Security, TotpConfig,
};
use crate::{Error, Result, Secret};
use serde::Deserialize;

pub(crate) fn parse(json: &[u8]) -> Result<Payload> {
    #[derive(Deserialize)]
    struct Probe {
        schema: u32,
    }
    let bad = |_| Error::MalformedPayload;
    let probe: Probe = serde_json::from_slice(json).map_err(bad)?;
    match probe.schema {
        SCHEMA => serde_json::from_slice(json).map_err(bad),
        2 => serde_json::from_slice::<PayloadV2>(json).map(Into::into).map_err(bad),
        1 => serde_json::from_slice::<PayloadV1>(json).map(Into::into).map_err(bad),
        _ => Err(Error::UnsupportedSchema),
    }
}

/// Esquema 2: igual que el actual, pero sin grupos.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PayloadV2 {
    #[serde(rename = "schema")]
    _schema: u32,
    revision: u64,
    name: String,
    created_at: u64,
    modified_at: u64,
    security: Security,
    entries: Vec<EntryV2>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryV2 {
    id: Id,
    title: String,
    category: String,
    tags: Vec<String>,
    notes: Secret,
    favorite: bool,
    created_at: u64,
    modified_at: u64,
    custom: Vec<CustomField>,
    data: EntryData,
}

impl From<PayloadV2> for Payload {
    fn from(v: PayloadV2) -> Self {
        Self {
            schema: SCHEMA,
            revision: v.revision,
            name: v.name,
            created_at: v.created_at,
            modified_at: v.modified_at,
            security: v.security,
            groups: Vec::new(),
            entries: v.entries.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<EntryV2> for Entry {
    fn from(e: EntryV2) -> Self {
        Self {
            id: e.id,
            title: e.title,
            category: e.category,
            tags: e.tags,
            notes: e.notes,
            favorite: e.favorite,
            created_at: e.created_at,
            modified_at: e.modified_at,
            custom: e.custom,
            groups: Vec::new(),
            data: e.data,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PayloadV1 {
    #[serde(rename = "schema")]
    _schema: u32,
    revision: u64,
    name: String,
    created_at: u64,
    modified_at: u64,
    security: Security,
    entries: Vec<EntryV1>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryV1 {
    id: Id,
    title: String,
    username: String,
    password: Secret,
    password_origin: PasswordOrigin,
    password_changed_at: u64,
    urls: Vec<String>,
    category: String,
    tags: Vec<String>,
    notes: Secret,
    favorite: bool,
    created_at: u64,
    modified_at: u64,
    totp: Option<TotpConfig>,
    custom: Vec<CustomField>,
    history: Vec<OldPassword>,
}

impl From<PayloadV1> for Payload {
    fn from(v: PayloadV1) -> Self {
        Self {
            schema: SCHEMA,
            revision: v.revision,
            name: v.name,
            created_at: v.created_at,
            modified_at: v.modified_at,
            security: v.security,
            groups: Vec::new(),
            entries: v.entries.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<EntryV1> for Entry {
    fn from(e: EntryV1) -> Self {
        Self {
            id: e.id,
            title: e.title,
            category: e.category,
            tags: e.tags,
            notes: e.notes,
            favorite: e.favorite,
            created_at: e.created_at,
            modified_at: e.modified_at,
            custom: e.custom,
            groups: Vec::new(),
            data: EntryData::Login(Login {
                username: e.username,
                password: e.password,
                password_origin: e.password_origin,
                password_changed_at: e.password_changed_at,
                urls: e.urls,
                totp: e.totp,
                history: e.history,
            }),
        }
    }
}
