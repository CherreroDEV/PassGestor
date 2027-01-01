//! Auditoria offline de credenciales. Devuelve solo identificadores.
use crate::model::{EntryData, Id, PasswordOrigin, Payload};
use crate::strength;
use serde::Serialize;
use std::collections::HashMap;

/// Por debajo de estos bits, una contrasena generada se considera debil.
pub const MIN_BITS: f64 = 64.0;
/// Antelacion con la que se avisa de una caducidad.
pub const EXPIRY_WARNING_DAYS: u64 = 30;
const DAY: u64 = 86_400;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Report {
    /// Grupos de entradas que comparten exactamente el mismo secreto.
    pub reused: Vec<Vec<Id>>,
    /// Solo contrasenas: la fortaleza de un token la decide su emisor.
    pub weak: Vec<Id>,
    pub old: Vec<Id>,
    /// Credenciales ya caducadas, primero la mas antigua.
    pub expired: Vec<Id>,
    /// Caducan en menos de `EXPIRY_WARNING_DAYS`, primero la mas proxima.
    pub expiring: Vec<Id>,
}

pub fn audit(payload: &Payload, now: u64, max_age_days: u32) -> Report {
    let mut report = Report::default();
    // Las claves son referencias: no se crean copias de los secretos.
    let mut groups: HashMap<&str, Vec<Id>> = HashMap::new();
    let (mut expired, mut expiring) = (Vec::new(), Vec::new());
    let max_age = u64::from(max_age_days) * DAY;
    for e in &payload.entries {
        let (secret, changed_at) = match &e.data {
            EntryData::Login(l) => (&l.password, l.password_changed_at),
            EntryData::ApiKey(k) => (&k.secret, k.secret_changed_at),
            EntryData::SecureNote(_) => continue,
        };
        if let EntryData::ApiKey(k) = &e.data
            && let Some(at) = k.expires_at
        {
            if at <= now {
                expired.push((at, e.id));
            } else if at - now < EXPIRY_WARNING_DAYS * DAY {
                expiring.push((at, e.id));
            }
        }
        if secret.is_empty() {
            continue;
        }
        groups.entry(secret.expose()).or_default().push(e.id);
        if now.saturating_sub(changed_at) > max_age {
            report.old.push(e.id);
        }
        if let EntryData::Login(l) = &e.data {
            let weak = match l.password_origin {
                PasswordOrigin::Generated { entropy_bits } => entropy_bits < MIN_BITS,
                // Sin entropia exacta posible: se estima.
                _ => strength::estimate(secret.expose()).score < 3,
            };
            if weak {
                report.weak.push(e.id);
            }
        }
    }
    report.reused = groups.into_values().filter(|g| g.len() > 1).collect();
    report.reused.sort();
    expired.sort_unstable();
    expiring.sort_unstable();
    report.expired = expired.into_iter().map(|(_, id)| id).collect();
    report.expiring = expiring.into_iter().map(|(_, id)| id).collect();
    report
}
