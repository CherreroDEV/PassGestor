//! Listado y busqueda. Nunca consulta ni devuelve campos secretos.
use crate::model::{Entry, Id, Payload};
use serde::Serialize;
use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};

#[derive(Clone, Debug, Default)]
pub struct Filter {
    pub favorites: bool,
    pub category: Option<String>,
    pub tag: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Summary {
    pub id: Id,
    pub title: String,
    pub username: String,
    pub url: Option<String>,
    pub category: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub has_totp: bool,
    pub modified_at: u64,
}

/// Cada palabra de `text` debe aparecer en algun campo visible, sin distinguir
/// mayusculas ni acentos.
pub fn query(payload: &Payload, text: &str, filter: &Filter) -> Vec<Summary> {
    let words: Vec<String> = text.split_whitespace().map(fold).collect();
    let mut found: Vec<(String, Summary)> = payload
        .entries
        .iter()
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
    let fields: Vec<String> =
        [&e.title, &e.username, &e.category].into_iter().chain(&e.urls).chain(&e.tags).map(|s| fold(s)).collect();
    words.iter().all(|w| fields.iter().any(|f| f.contains(w.as_str())))
}

fn summary(e: &Entry) -> Summary {
    Summary {
        id: e.id,
        title: e.title.clone(),
        username: e.username.clone(),
        url: e.urls.first().cloned(),
        category: e.category.clone(),
        tags: e.tags.clone(),
        favorite: e.favorite,
        has_totp: e.totp.is_some(),
        modified_at: e.modified_at,
    }
}

fn fold(s: &str) -> String {
    s.nfd().filter(|c| !is_combining_mark(*c)).flat_map(char::to_lowercase).collect()
}
