//! Auditoria offline de contrasenas. Devuelve solo identificadores.
use crate::model::{Id, PasswordOrigin, Payload};
use crate::strength;
use serde::Serialize;
use std::collections::HashMap;

/// Por debajo de estos bits, una contrasena generada se considera debil.
pub const MIN_BITS: f64 = 64.0;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Report {
    /// Grupos de entradas que comparten exactamente la misma contrasena.
    pub reused: Vec<Vec<Id>>,
    pub weak: Vec<Id>,
    pub old: Vec<Id>,
}

pub fn audit(payload: &Payload, now: u64, max_age_days: u32) -> Report {
    let mut report = Report::default();
    // Las claves son referencias: no se crean copias de las contrasenas.
    let mut groups: HashMap<&str, Vec<Id>> = HashMap::new();
    let max_age = u64::from(max_age_days) * 86_400;
    for e in payload.entries.iter().filter(|e| !e.password.is_empty()) {
        groups.entry(e.password.expose()).or_default().push(e.id);
        let weak = match e.password_origin {
            PasswordOrigin::Generated { entropy_bits } => entropy_bits < MIN_BITS,
            // Sin entropia exacta posible: se estima.
            _ => strength::estimate(e.password.expose()).score < 3,
        };
        if weak {
            report.weak.push(e.id);
        }
        if now.saturating_sub(e.password_changed_at) > max_age {
            report.old.push(e.id);
        }
    }
    report.reused = groups.into_values().filter(|g| g.len() > 1).collect();
    report.reused.sort();
    report
}
