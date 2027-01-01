//! Listado y busqueda. Nunca consulta ni devuelve campos secretos.
use crate::model::{Entry, EntryData, EntryKind, Environment, Group, GroupColor, Id, Payload};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Filter {
    pub kind: Option<EntryKind>,
    pub favorites: bool,
    pub category: Option<String>,
    pub tag: Option<String>,
    pub group: Option<Id>,
    /// Solo entradas que no pertenecen a ningun grupo.
    pub ungrouped: bool,
    /// Correo ya normalizado, tal como lo devuelve `overview`.
    pub email: Option<String>,
    pub environment: Option<String>,
}

/// Lo que necesita la barra lateral. Se calcula en cada consulta y no se guarda.
#[derive(Debug, PartialEq, Serialize)]
pub struct Overview {
    pub groups: Vec<GroupCount>,
    pub ungrouped: usize,
    /// Correos usados como usuario, primero los que tienen mas cuentas.
    pub emails: Vec<EmailCount>,
    /// Entornos presentes, para ofrecer solo filtros con resultados.
    pub environments: Vec<String>,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct GroupCount {
    pub id: Id,
    pub name: String,
    pub description: String,
    pub color: GroupColor,
    pub count: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct EmailCount {
    pub email: String,
    pub count: usize,
}

pub fn overview(payload: &Payload) -> Overview {
    let mut members: HashMap<Id, usize> = HashMap::new();
    let mut emails: HashMap<String, usize> = HashMap::new();
    let mut environments = BTreeSet::new();
    for e in &payload.entries {
        e.groups.iter().for_each(|g| *members.entry(*g).or_default() += 1);
        if let Some(address) = email(e) {
            *emails.entry(address).or_default() += 1;
        }
        if let EntryData::ApiKey(k) = &e.data {
            environments.insert(environment(&k.environment).to_owned());
        }
    }
    let mut emails: Vec<EmailCount> = emails.into_iter().map(|(email, count)| EmailCount { email, count }).collect();
    emails.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.email.cmp(&b.email)));
    let group = |g: &Group| GroupCount {
        id: g.id,
        name: g.name.clone(),
        description: g.description.clone(),
        color: g.color,
        count: members.get(&g.id).copied().unwrap_or(0),
    };
    Overview {
        groups: payload.groups.iter().map(group).collect(),
        ungrouped: payload.entries.iter().filter(|e| e.groups.is_empty()).count(),
        emails,
        environments: environments.into_iter().collect(),
    }
}

/// Correo de un inicio de sesion, en minusculas y sin espacios en los extremos.
/// Un nombre de usuario que no tiene forma de correo no cuenta.
fn email(e: &Entry) -> Option<String> {
    let EntryData::Login(l) = &e.data else { return None };
    let address = l.username.trim().to_lowercase();
    let (local, domain) = address.split_once('@')?;
    let dotted = domain.split('.').count() > 1 && domain.split('.').all(|part| !part.is_empty());
    let valid = !local.is_empty() && dotted && !domain.contains('@') && !address.contains(char::is_whitespace);
    valid.then_some(address)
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
        .filter(|e| filter.group.is_none_or(|g| e.groups.contains(&g)))
        .filter(|e| !filter.ungrouped || e.groups.is_empty())
        .filter(|e| filter.email.is_none() || email(e) == filter.email)
        .filter(|e| filter.environment.as_ref().is_none_or(|wanted| in_environment(e, wanted)))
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

fn in_environment(e: &Entry, wanted: &str) -> bool {
    matches!(&e.data, EntryData::ApiKey(k) if environment(&k.environment) == wanted)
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
