//! Tipos que cruzan la frontera IPC. Ningun listado ni detalle contiene secretos:
//! solo indican si existen.
use serde::{Deserialize, Serialize};
use vault_core::model::{ApiKey, CustomField, Entry, EntryData, Environment, Id, Login, SecureNote, TotpConfig};
use vault_core::{Error, Secret};

/// Error para la interfaz: un codigo estable, sin rutas ni detalles internos.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Failure {
    pub code: &'static str,
    /// Texto fijo del codigo fuente que indica que campo no es valido.
    pub detail: Option<&'static str>,
}

impl Failure {
    pub const LOCKED: Self = Self { code: "locked", detail: None };
    pub const CLIPBOARD: Self = Self { code: "clipboard", detail: None };
    pub const TRAY: Self = Self { code: "tray", detail: None };
    pub const HELLO_CANCELED: Self = Self { code: "hello_canceled", detail: None };
    pub const HELLO_UNAVAILABLE: Self = Self { code: "hello_unavailable", detail: None };
    pub const HELLO_EXPIRED: Self = Self { code: "hello_expired", detail: None };
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let code = match &e {
            Error::NotAVault => "not_a_vault",
            Error::UnsupportedVersion | Error::UnsupportedSchema => "too_new",
            Error::UnlockFailed => "unlock_failed",
            Error::Tampered | Error::MalformedHeader | Error::MalformedPayload | Error::KdfParamsOutOfRange => {
                "damaged"
            }
            Error::StaleDeviceKey => "hello_stale",
            Error::NoRecovery => "no_recovery",
            Error::InvalidRecoveryKey => "bad_recovery_key",
            Error::WeakPassword => "weak_password",
            Error::InvalidInput(_) => "invalid_input",
            Error::TooLarge => "too_large",
            Error::InUse => "in_use",
            Error::Conflict => "conflict",
            Error::AlreadyExists => "already_exists",
            Error::NotFound => "not_found",
            Error::NetworkLocation => "network_location",
            Error::UnknownImportFormat => "unknown_import",
            Error::EncryptedImport => "encrypted_import",
            Error::OutOfMemory => "out_of_memory",
            Error::Rng | Error::Crypto => "internal",
            Error::Io(_) => "io",
        };
        let detail = if let Error::InvalidInput(what) = e { Some(what) } else { None };
        Self { code, detail }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Detail {
    id: Id,
    title: String,
    category: String,
    tags: Vec<String>,
    favorite: bool,
    has_notes: bool,
    created_at: u64,
    modified_at: u64,
    custom: Vec<CustomDetail>,
    groups: Vec<Id>,
    data: DataDetail,
}

#[derive(Debug, Serialize)]
pub struct CustomDetail {
    id: Id,
    label: String,
    hidden: bool,
    /// Solo si el usuario lo marco como visible.
    value: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", rename_all_fields = "camelCase")]
pub enum DataDetail {
    Login {
        username: String,
        has_password: bool,
        entropy_bits: Option<f64>,
        password_changed_at: u64,
        urls: Vec<String>,
        has_totp: bool,
        history: Vec<Past>,
    },
    ApiKey {
        provider: String,
        environment: Environment,
        variable: String,
        key_id: String,
        has_secret: bool,
        has_refresh_token: bool,
        scopes: Vec<String>,
        expires_at: Option<u64>,
        secret_changed_at: u64,
        history: Vec<Past>,
    },
    SecureNote {
        has_content: bool,
        lines: usize,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Past {
    replaced_at: u64,
    key_id: String,
    has_refresh_token: bool,
}

impl From<&Entry> for Detail {
    fn from(e: &Entry) -> Self {
        let data = match &e.data {
            EntryData::Login(l) => DataDetail::Login {
                username: l.username.clone(),
                has_password: !l.password.is_empty(),
                entropy_bits: match l.password_origin {
                    vault_core::model::PasswordOrigin::Generated { entropy_bits } => Some(entropy_bits),
                    _ => None,
                },
                password_changed_at: l.password_changed_at,
                urls: l.urls.clone(),
                has_totp: l.totp.is_some(),
                history: l
                    .history
                    .iter()
                    .map(|h| Past { replaced_at: h.replaced_at, key_id: String::new(), has_refresh_token: false })
                    .collect(),
            },
            EntryData::ApiKey(k) => DataDetail::ApiKey {
                provider: k.provider.clone(),
                environment: k.environment.clone(),
                variable: k.variable.clone(),
                key_id: k.key_id.clone(),
                has_secret: !k.secret.is_empty(),
                has_refresh_token: !k.refresh_token.is_empty(),
                scopes: k.scopes.clone(),
                expires_at: k.expires_at,
                secret_changed_at: k.secret_changed_at,
                history: k
                    .history
                    .iter()
                    .map(|r| Past {
                        replaced_at: r.replaced_at,
                        key_id: r.key_id.clone(),
                        has_refresh_token: !r.refresh_token.is_empty(),
                    })
                    .collect(),
            },
            EntryData::SecureNote(n) => {
                DataDetail::SecureNote { has_content: !n.content.is_empty(), lines: n.content.expose().lines().count() }
            }
        };
        let visible = |c: &CustomField| (!c.hidden).then(|| c.value.expose().to_owned());
        Self {
            id: e.id,
            title: e.title.clone(),
            category: e.category.clone(),
            tags: e.tags.clone(),
            favorite: e.favorite,
            has_notes: !e.notes.is_empty(),
            created_at: e.created_at,
            modified_at: e.modified_at,
            custom: e
                .custom
                .iter()
                .map(|c| CustomDetail { id: c.id, label: c.label.clone(), hidden: c.hidden, value: visible(c) })
                .collect(),
            groups: e.groups.clone(),
            data,
        }
    }
}

/// Dato concreto que se puede mostrar o copiar, uno por llamada.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(tag = "name", rename_all = "snake_case", deny_unknown_fields)]
pub enum Field {
    Username,
    Password,
    Notes,
    KeyId,
    Secret,
    RefreshToken,
    /// `VARIABLE=secreto`
    EnvLine,
    Content,
    Custom {
        id: String,
    },
    History {
        index: usize,
    },
    HistoryRefreshToken {
        index: usize,
    },
}

impl Field {
    pub fn read(&self, e: &Entry) -> Result<Secret, Failure> {
        let found = match (self, &e.data) {
            (Self::Notes, _) => Some(e.notes.clone()),
            (Self::Custom { id }, _) => {
                let id = Id::parse(id)?;
                e.custom.iter().find(|c| c.id == id).map(|c| c.value.clone())
            }
            (Self::Username, EntryData::Login(l)) => Some(Secret::new(&l.username)),
            (Self::Password, EntryData::Login(l)) => Some(l.password.clone()),
            (Self::History { index }, EntryData::Login(l)) => l.history.get(*index).map(|h| h.password.clone()),
            (Self::KeyId, EntryData::ApiKey(k)) => Some(Secret::new(&k.key_id)),
            (Self::Secret, EntryData::ApiKey(k)) => Some(k.secret.clone()),
            (Self::RefreshToken, EntryData::ApiKey(k)) => Some(k.refresh_token.clone()),
            (Self::EnvLine, EntryData::ApiKey(k)) => Some(k.env_line()?),
            (Self::History { index }, EntryData::ApiKey(k)) => k.history.get(*index).map(|r| r.secret.clone()),
            (Self::HistoryRefreshToken { index }, EntryData::ApiKey(k)) => {
                k.history.get(*index).map(|r| r.refresh_token.clone())
            }
            (Self::Content, EntryData::SecureNote(n)) => Some(n.content.clone()),
            _ => None,
        };
        found.ok_or(Error::NotFound.into())
    }
}

/// Cambios de una entrada. En los secretos, `null` significa conservar el actual.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Patch {
    title: String,
    category: String,
    tags: Vec<String>,
    favorite: bool,
    notes: Option<Secret>,
    custom: Vec<CustomPatch>,
    groups: Vec<Id>,
    data: DataPatch,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CustomPatch {
    id: Option<Id>,
    label: String,
    hidden: bool,
    value: Option<Secret>,
}

// Etiquetado externo: el interno copiaria los secretos en un buffer intermedio.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DataPatch {
    Login(LoginPatch),
    ApiKey(ApiKeyPatch),
    SecureNote(NotePatch),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LoginPatch {
    username: String,
    password: Option<Secret>,
    urls: Vec<String>,
    /// Base32 o `otpauth://`; vacio para quitarlo.
    totp: Option<Secret>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApiKeyPatch {
    provider: String,
    environment: Environment,
    variable: String,
    key_id: String,
    secret: Option<Secret>,
    refresh_token: Option<Secret>,
    scopes: Vec<String>,
    expires_at: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NotePatch {
    content: Option<Secret>,
}

fn clean(list: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in list.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !out.iter().any(|o| o == item) {
            out.push(item.to_owned());
        }
    }
    out
}

fn set(target: &mut Secret, value: Option<Secret>) {
    if let Some(v) = value {
        *target = v;
    }
}

impl Patch {
    /// Entrada vacia del tipo que describe el cambio.
    pub fn blank(&self) -> Entry {
        let data = match &self.data {
            DataPatch::Login(_) => EntryData::Login(Login::default()),
            DataPatch::ApiKey(_) => EntryData::ApiKey(ApiKey::default()),
            DataPatch::SecureNote(_) => EntryData::SecureNote(SecureNote::default()),
        };
        Entry::new("", data)
    }

    pub fn new_password(&self) -> Option<&Secret> {
        if let DataPatch::Login(l) = &self.data { l.password.as_ref() } else { None }
    }

    pub fn apply(self, e: &mut Entry, origin: vault_core::model::PasswordOrigin) -> vault_core::Result<()> {
        if self.title.trim().is_empty() {
            return Err(Error::InvalidInput("titulo"));
        }
        let mut custom = Vec::with_capacity(self.custom.len());
        for c in self.custom {
            let old = c.id.and_then(|id| e.custom.iter().find(|o| o.id == id));
            let value = c.value.or_else(|| old.map(|o| o.value.clone())).unwrap_or_default();
            let id = old.map_or_else(Id::random, |o| Ok(o.id))?;
            custom.push(CustomField { id, label: c.label.trim().to_owned(), value, hidden: c.hidden });
        }
        match (self.data, &mut e.data) {
            (DataPatch::Login(p), EntryData::Login(l)) => {
                l.username = p.username.trim().to_owned();
                l.urls = clean(p.urls);
                if let Some(password) = p.password
                    && password != l.password
                {
                    l.password = password;
                    l.password_origin = origin;
                }
                if let Some(totp) = p.totp {
                    l.totp =
                        if totp.expose().trim().is_empty() { None } else { Some(TotpConfig::parse(totp.expose())?) };
                }
            }
            (DataPatch::ApiKey(p), EntryData::ApiKey(k)) => {
                k.provider = p.provider.trim().to_owned();
                k.environment = p.environment;
                k.variable = p.variable.trim().to_owned();
                k.key_id = p.key_id.trim().to_owned();
                k.scopes = clean(p.scopes);
                k.expires_at = p.expires_at;
                set(&mut k.secret, p.secret);
                set(&mut k.refresh_token, p.refresh_token);
            }
            (DataPatch::SecureNote(p), EntryData::SecureNote(n)) => set(&mut n.content, p.content),
            _ => return Err(Error::InvalidInput("tipo de entrada")),
        }
        e.title = self.title.trim().to_owned();
        e.category = self.category.trim().to_owned();
        e.tags = clean(self.tags);
        e.favorite = self.favorite;
        set(&mut e.notes, self.notes);
        e.custom = custom;
        e.groups = self.groups;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use vault_core::model::PasswordOrigin::Manual;

    fn patch(data: serde_json::Value) -> Patch {
        let base = json!({"title":" T ","category":"c","tags":["a"," a ",""],"favorite":false,"notes":"NOTASECRETA","groups":[],
            "custom":[{"id":null,"label":"PIN","hidden":true,"value":"CAMPOSECRETO"},{"id":null,"label":"Plan","hidden":false,"value":"pro"}],
            "data":data});
        serde_json::from_value(base).expect("patch")
    }

    fn entry(data: serde_json::Value) -> Entry {
        let p = patch(data);
        let mut e = p.blank();
        p.apply(&mut e, Manual).expect("aplicar");
        e
    }

    fn api() -> serde_json::Value {
        json!({"api_key":{"provider":"P","environment":"prod","variable":"MI_CLAVE","keyId":"id1","secret":"TOKENSECRETO",
            "refreshToken":"REFRESCOSECRETO","scopes":["r"],"expiresAt":9}})
    }

    #[test]
    fn details_never_contain_secrets() {
        for data in [
            json!({"login":{"username":"ana","password":"CLAVESECRETA","urls":["u"],"totp":"JBSWY3DPEHPK3PXP"}}),
            api(),
            json!({"secure_note":{"content":"CONTENIDOSECRETO\nx"}}),
        ] {
            let text = serde_json::to_string(&Detail::from(&entry(data))).expect("json");
            assert!(!text.contains("SECRET") && !text.contains("JBSWY3"), "{text}");
            assert!(text.contains("\"pro\"") && text.contains("\"hasNotes\":true"));
        }
    }

    #[test]
    fn null_keeps_the_current_secret() {
        let mut e = entry(api());
        let id = e.custom[0].id;
        let keep = json!({"title":"Nuevo","category":"","tags":[],"favorite":true,"notes":null,"groups":["000102030405060708090a0b0c0d0e0f"],
            "custom":[{"id":id,"label":"PIN2","hidden":true,"value":null}],
            "data":{"api_key":{"provider":"P","environment":{"custom":"qa"},"variable":"","keyId":"","secret":null,"refreshToken":"","scopes":[],"expiresAt":null}}});
        serde_json::from_value::<Patch>(keep).expect("patch").apply(&mut e, Manual).expect("aplicar");
        let read = |f: Field| f.read(&e).map(|s| s.expose().to_owned());
        assert_eq!(read(Field::Secret).as_deref(), Ok("TOKENSECRETO"));
        assert_eq!(read(Field::RefreshToken).as_deref(), Ok(""), "cadena vacia borra");
        assert_eq!(read(Field::Notes).as_deref(), Ok("NOTASECRETA"));
        assert_eq!(read(Field::Custom { id: id.to_string() }).as_deref(), Ok("CAMPOSECRETO"));
        assert!(read(Field::EnvLine).is_err(), "sin variable");
        assert_eq!((e.title.as_str(), e.custom.len()), ("Nuevo", 1));
        assert_eq!(e.groups, [Id::parse("000102030405060708090a0b0c0d0e0f").expect("id")]);
    }

    #[test]
    fn fields_only_apply_to_their_type() {
        let e = entry(api());
        assert_eq!(Field::EnvLine.read(&e).map(|s| s.expose().to_owned()).as_deref(), Ok("MI_CLAVE=TOKENSECRETO"));
        for f in [
            Field::Password,
            Field::Username,
            Field::Content,
            Field::History { index: 0 },
            Field::Custom { id: "x".into() },
        ] {
            assert!(f.read(&e).is_err(), "{f:?}");
        }
        let ok: Field = serde_json::from_value(json!({"name":"history","index":2})).expect("campo");
        assert_eq!(ok, Field::History { index: 2 });
        assert!(serde_json::from_value::<Field>(json!({"name":"dek"})).is_err());
    }

    #[test]
    fn invalid_patches_are_refused() {
        let mut e = entry(api());
        assert!(patch(json!({"secure_note":{"content":null}})).apply(&mut e, Manual).is_err(), "cambio de tipo");
        let login = json!({"login":{"username":"","password":null,"urls":[],"totp":"no válido"}});
        let p = patch(login);
        let mut e = p.blank();
        assert!(p.apply(&mut e, Manual).is_err());
        let extra = json!({"secure_note":{"content":null,"otro":1}});
        assert!(serde_json::from_value::<DataPatch>(extra).is_err());
    }
}
