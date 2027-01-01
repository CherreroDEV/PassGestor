//! Listado y busqueda. Nunca consulta ni devuelve campos secretos.
use crate::model::{Entry, EntryData, EntryKind, Environment, Id, Payload};
use serde::{Deserialize, Serialize};
use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Filter {
    pub kind: Option<EntryKind>,
    pub favorites: bool,
    pub category: Option<String>,
    pub tag: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub id: Id,
    pub kind: EntryKind,
    pub title: String,
    /// Usuario, URL o proveedor: un dato visible que ayuda a distinguirla.
    pub subtitle: String,
    pub category: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub has_totp: bool,
    pub has_variable: bool,
    pub environment: Option<String>,
    pub expires_at: Option<u64>,
    pub modified_at: u64,
}

/// Cada palabra de `text` debe aparecer en algun campo visible, sin distinguir
/// mayusculas ni acentos.
pub fn query(payload: &Payload, text: &str, filter: &Filter) -> Vec<Summary> {
    let words: Vec<String> = text.split_whitespace().map(fold).collect();
    let mut found: Vec<(String, Summary)> = payload
        .entries
        .iter()
        .filter(|e| filter.kind.is_none_or(|k| k == e.data.kind()))
        .filter(|e| !filter.favorites || e.favorite)
        .filter(|e| filter.category.as_ref().is_none_or(|c| *c == e.category))
        .filter(|e| filter.tag.as_ref().is_none_or(|t| e.tags.contains(t)))
        .filter(|e| matches(e, &words))
        .map(|e| (fold(&e.title), summary(e)))
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.id.cmp(&b.1.id)));
    found.into_iter().map(|(_, s)| s).collect()
}

fn matches(e: &Entry, words: &[String]) -> bool {
    if words.is_empty() {
        return true;
    }
    let mut fields = vec![fold(&e.title), fold(&e.category)];
    fields.extend(e.tags.iter().map(|t| fold(t)));
    match &e.data {
        EntryData::Login(l) => {
            fields.push(fold(&l.username));
            fields.extend(l.urls.iter().map(|u| fold(u)));
        }
        EntryData::ApiKey(k) => {
            fields.extend([&k.provider, &k.variable, &k.key_id].map(|s| fold(s)));
            fields.push(fold(environment(&k.environment)));
            fields.extend(k.scopes.iter().map(|s| fold(s)));
        }
        EntryData::SecureNote(_) => {}
    }
    words.iter().all(|w| fields.iter().any(|f| f.contains(w.as_str())))
}

fn environment(e: &Environment) -> &str {
    match e {
        Environment::Dev => "dev",
        Environment::Staging => "staging",
        Environment::Prod => "prod",
        Environment::Custom(name) => name,
    }
}

fn summary(e: &Entry) -> Summary {
    let mut s = Summary {
        id: e.id,
        kind: e.data.kind(),
        title: e.title.clone(),
        subtitle: String::new(),
        category: e.category.clone(),
        tags: e.tags.clone(),
        favorite: e.favorite,
        has_totp: false,
        has_variable: false,
        environment: None,
        expires_at: None,
        modified_at: e.modified_at,
    };
    match &e.data {
        EntryData::Login(l) => {
            s.subtitle =
                if l.username.is_empty() { l.urls.first().cloned().unwrap_or_default() } else { l.username.clone() };
            s.has_totp = l.totp.is_some();
        }
        EntryData::ApiKey(k) => {
            s.subtitle = k.provider.clone();
            s.has_variable = !k.variable.is_empty();
            s.environment = Some(environment(&k.environment).to_owned());
            s.expires_at = k.expires_at;
        }
        EntryData::SecureNote(_) => {}
    }
    s
}

fn fold(s: &str) -> String {
    s.nfd().filter(|c| !is_combining_mark(*c)).flat_map(char::to_lowercase).collect()
}
