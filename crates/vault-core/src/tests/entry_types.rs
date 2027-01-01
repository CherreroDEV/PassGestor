//! Claves de API, notas seguras, caducidad y compatibilidad de esquemas.
use super::*;
use crate::format::SlotType;
use crate::health;
use crate::import;
use crate::model::*;
use crate::search::{self, Filter};
use crate::vault::{new_keys, open_with_dek, seal};
use crate::{Secret, crypto, migrate};
use proptest::prelude::*;

const DAY: u64 = 86_400;
const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIBVQ==\r\n\n  \ttabulado \u{1F511}\n-----END PRIVATE KEY-----\n";

fn api(title: &str, secret: &str) -> Entry {
    let mut k = ApiKey::default();
    k.secret = Secret::new(secret);
    Entry::new(title, EntryData::ApiKey(k))
}

fn key_mut(e: &mut Entry) -> &mut ApiKey {
    match &mut e.data {
        EntryData::ApiKey(k) => k,
        _ => panic!("no es una clave de API"),
    }
}

fn key(p: &Payload, id: Id) -> &ApiKey {
    match &p.entry(id).unwrap().data {
        EntryData::ApiKey(k) => k,
        _ => panic!("no es una clave de API"),
    }
}

fn full_key() -> Entry {
    let mut e = api("OpenAI", "sk-proj-secreto");
    e.notes = Secret::new("nota");
    let k = key_mut(&mut e);
    k.provider = "OpenAI".into();
    k.environment = Environment::Custom("Demo cliente".into());
    k.variable = "OPENAI_API_KEY".into();
    k.key_id = "org-123".into();
    k.refresh_token = Secret::new("refresco");
    k.scopes = vec!["chat:read".into(), "models".into()];
    k.expires_at = Some(2_000_000_000);
    e
}

#[test]
fn every_type_survives_save_and_reopen() {
    let f = Fixture::new();
    let mut s = f.create();
    s.transact(|p| {
        p.add(login("Correo"), 1)?;
        p.add(full_key(), 1)?;
        p.add(Entry::new("Clave SSH", EntryData::SecureNote(SecureNote { content: Secret::new(PEM) })), 1)
    })
    .unwrap();
    let saved = s.payload().clone();
    drop(s);
    let s = f.open(PASSWORD).unwrap();
    assert_eq!(*s.payload(), saved);
    let kinds: Vec<_> = s.payload().entries.iter().map(|e| e.data.kind()).collect();
    assert_eq!(kinds, [EntryKind::Login, EntryKind::ApiKey, EntryKind::SecureNote]);
    let EntryData::SecureNote(note) = &s.payload().entries[2].data else { panic!() };
    assert_eq!(note.content.expose(), PEM, "saltos de linea conservados byte a byte");
}

/// El formato en disco es un contrato: cambiarlo exige subir `SCHEMA`.
#[test]
fn json_shape_is_stable() {
    let json = serde_json::to_value(full_key()).unwrap();
    assert_eq!(
        json["data"],
        serde_json::json!({"api_key": {
            "provider": "OpenAI", "environment": {"custom": "Demo cliente"}, "variable": "OPENAI_API_KEY",
            "key_id": "org-123", "secret": "sk-proj-secreto", "refresh_token": "refresco",
            "scopes": ["chat:read", "models"], "expires_at": 2_000_000_000u64, "secret_changed_at": 0, "history": []
        }})
    );
    for (environment, text) in
        [(Environment::Dev, "\"dev\""), (Environment::Staging, "\"staging\""), (Environment::Prod, "\"prod\"")]
    {
        assert_eq!(serde_json::to_string(&environment).unwrap(), text);
    }
    let note = Entry::new("n", EntryData::SecureNote(SecureNote { content: Secret::new("a\nb") }));
    assert_eq!(serde_json::to_value(note).unwrap()["data"], serde_json::json!({"secure_note": {"content": "a\nb"}}));
}

const V1: &str = r#"{"schema":1,"revision":4,"name":"Vieja","created_at":1,"modified_at":2,
  "security":{"autolock_secs":60,"clipboard_secs":10,"lock_on_minimize":false,"block_capture":true},
  "entries":[{"id":"000102030405060708090a0b0c0d0e0f","title":"Correo","username":"ana","password":"p",
  "password_origin":{"kind":"generated","entropy_bits":99.5},"password_changed_at":7,"urls":["https://a.example"],
  "category":"c","tags":["t"],"notes":"n","favorite":true,"created_at":5,"modified_at":6,
  "totp":{"secret":"JBSWY3DPEHPK3PXP","algorithm":"Sha1","digits":6,"period":30},
  "custom":[{"id":"0f0e0d0c0b0a09080706050403020100","label":"PIN","value":"1","hidden":true}],
  "history":[{"password":"vieja","replaced_at":3}]}]}"#;

#[test]
fn schema_1_is_migrated_without_loss() {
    let p = migrate::parse(V1.as_bytes()).unwrap();
    assert_eq!((p.schema, p.revision, p.name.as_str(), p.security.autolock_secs), (SCHEMA, 4, "Vieja", 60));
    let e = &p.entries[0];
    assert_eq!((e.title.as_str(), e.category.as_str(), e.notes.expose(), e.favorite), ("Correo", "c", "n", true));
    assert_eq!((e.id.to_string().as_str(), e.created_at, e.modified_at), ("000102030405060708090a0b0c0d0e0f", 5, 6));
    assert_eq!((e.tags[0].as_str(), e.custom[0].value.expose()), ("t", "1"));
    let l = login_ref(e);
    assert_eq!((l.username.as_str(), l.password.expose(), l.password_changed_at), ("ana", "p", 7));
    assert_eq!(l.password_origin, PasswordOrigin::Generated { entropy_bits: 99.5 });
    assert_eq!((l.urls[0].as_str(), l.history[0].password.expose()), ("https://a.example", "vieja"));
    assert_eq!(l.totp.as_ref().unwrap().secret.expose(), "JBSWY3DPEHPK3PXP");
}

/// Abrir una boveda del esquema 1 no la modifica; el primer guardado la actualiza.
#[test]
fn schema_1_vault_is_upgraded_on_first_save() {
    let f = Fixture::new();
    let mut rng = SeededRng::new(3);
    let (mut header, dek, _) = new_keys(&mut rng, [1; 16], &pw(PASSWORD), CHEAP, false).unwrap();
    // Se construye a mano, porque el codigo actual ya no escribe el esquema 1.
    let plain_len = crate::format::BLOCK;
    header.payload_len = (plain_len + 16) as u64;
    let raw = header.to_bytes();
    let mut body = (V1.len() as u64).to_le_bytes().to_vec();
    body.extend_from_slice(V1.as_bytes());
    body.resize(plain_len, 0);
    let tag = crypto::seal_payload(&dek, &header.payload_nonce, &raw, &mut body).unwrap();
    let file = [&raw[..], &body, &tag].concat();
    std::fs::write(&f.path, &file).unwrap();

    let mut s = f.open(PASSWORD).unwrap();
    assert_eq!(f.bytes(), file);
    s.transact(|p| p.add(full_key(), 9)).unwrap();
    drop(s);
    let p = f.open(PASSWORD).unwrap().payload().clone();
    assert_eq!((p.schema, p.revision, p.entries.len()), (SCHEMA, 5, 2));
    assert_eq!(login_ref(&p.entries[0]).password.expose(), "p");
}

#[test]
fn unknown_types_and_fields_are_refused_instead_of_dropped() {
    let (header, dek, _) = new_keys(&mut SeededRng::new(1), [1; 16], &pw(PASSWORD), CHEAP, false).unwrap();
    let mut p = Payload::new("x", 1);
    p.add(full_key(), 1).unwrap();
    let good = serde_json::to_string(&p).unwrap();
    assert!(migrate::parse(good.as_bytes()).is_ok());
    for bad in [
        good.replace("\"api_key\":", "\"passkey\":"),
        good.replace("\"provider\":", "\"nuevo\":1,\"provider\":"),
        good.replace("\"title\":", "\"nuevo\":1,\"title\":"),
        good.replace("\"schema\":3", "\"schema\":1"),
        good.replace("\"schema\":3", "\"schema\":2"),
    ] {
        assert_ne!(bad, good);
        assert_eq!(migrate::parse(bad.as_bytes()).unwrap_err(), Error::MalformedPayload);
    }
    for schema in [0, 4, 99] {
        let text = good.replace("\"schema\":3", &format!("\"schema\":{schema}"));
        assert_eq!(migrate::parse(text.as_bytes()).unwrap_err(), Error::UnsupportedSchema);
    }
    let (_, file) = seal(&mut SeededRng::new(2), &header, &dek, &p).unwrap();
    assert_eq!(open_with_dek(file, &dek).unwrap().1, p);
    assert_eq!(header.password.kind, SlotType::Password);
}

#[test]
fn rotations_keep_the_whole_previous_credential() {
    let mut p = Payload::new("x", 1);
    let id = p.add(full_key(), 10).unwrap();
    assert_eq!(key(&p, id).secret_changed_at, 10);
    // Editar metadatos no es una rotacion.
    p.update(id, 20, |e| key_mut(e).scopes.clear()).unwrap();
    assert!(key(&p, id).history.is_empty());
    p.update(id, 30, |e| {
        let k = key_mut(e);
        k.key_id = "org-456".into();
        k.secret = Secret::new("sk-nuevo");
    })
    .unwrap();
    let k = key(&p, id);
    let r = &k.history[0];
    assert_eq!(
        (r.key_id.as_str(), r.secret.expose(), r.refresh_token.expose()),
        ("org-123", "sk-proj-secreto", "refresco")
    );
    assert_eq!((r.replaced_at, k.secret_changed_at), (30, 30));
    // Renovar solo el token secundario tambien se registra, sin rejuvenecer el principal.
    p.update(id, 40, |e| key_mut(e).refresh_token = Secret::new("otro")).unwrap();
    let k = key(&p, id);
    assert_eq!((k.history.len(), k.history[0].refresh_token.expose(), k.secret_changed_at), (2, "refresco", 30));
    for i in 0..30 {
        p.update(id, 50 + i, |e| key_mut(e).secret = Secret::new(&format!("s{i}"))).unwrap();
    }
    assert_eq!(key(&p, id).history.len(), MAX_HISTORY);
}

#[test]
fn history_and_type_cannot_be_rewritten_by_an_edit() {
    let mut p = Payload::new("x", 1);
    let id = p.add(full_key(), 1).unwrap();
    p.update(id, 2, |e| key_mut(e).secret = Secret::new("b")).unwrap();
    p.update(id, 3, |e| key_mut(e).history.clear()).unwrap();
    assert_eq!(key(&p, id).history.len(), 1);
    let before = p.clone();
    assert!(p.update(id, 4, |e| e.data = EntryData::default()).is_err());
    assert_eq!(p, before);
}

#[test]
fn filling_an_empty_secret_is_not_a_rotation() {
    let mut p = Payload::new("x", 1);
    let id = p.add(api("x", ""), 1).unwrap();
    p.update(id, 2, |e| key_mut(e).secret = Secret::new("a")).unwrap();
    assert!(key(&p, id).history.is_empty());
}

#[test]
fn env_line() {
    let line = |variable: &str, secret: &str| {
        let mut e = api("x", secret);
        key_mut(&mut e).variable = variable.into();
        let EntryData::ApiKey(k) = &e.data else { panic!() };
        k.env_line().map(|s| s.expose().to_owned())
    };
    assert_eq!(line("OPENAI_API_KEY", "sk-a=b/c+d").unwrap(), "OPENAI_API_KEY=sk-a=b/c+d");
    assert!(line("", "x").is_err() && line("A", "").is_err());
    for injected in ["a\nEVIL=1", "a\rb", "a\0b"] {
        assert!(line("A", injected).is_err());
    }
}

#[test]
fn api_key_validation() {
    let save = |edit: &dyn Fn(&mut ApiKey)| {
        let mut p = Payload::new("x", 1);
        let mut e = full_key();
        edit(key_mut(&mut e));
        p.add(e, 1).unwrap();
        p.validate()
    };
    for ok in ["", "A", "_x9", "OPENAI_API_KEY"] {
        assert_eq!(save(&|k| k.variable = ok.into()), Ok(()), "{ok}");
    }
    for bad in ["9A", "A B", "A=B", "A-B", "Ñ", "A\n"] {
        assert!(save(&|k| k.variable = bad.into()).is_err(), "{bad}");
    }
    assert!(save(&|k| k.environment = Environment::Custom("  ".into())).is_err());
    assert!(save(&|k| k.expires_at = Some(u64::MAX)).is_err());
    assert!(save(&|k| k.secret = Secret::new(&"x".repeat(64 * 1024))).is_ok());
    assert!(save(&|k| k.secret = Secret::new(&"x".repeat(64 * 1024 + 1))).is_err());
}

#[test]
fn expiry_audit_boundaries() {
    let now = 1000 * DAY;
    let cases = [
        ("caducada hace mucho", Some(now - 100 * DAY)),
        ("caduca justo ahora", Some(now)),
        ("en un segundo", Some(now + 1)),
        ("en 29 dias", Some(now + 29 * DAY)),
        ("un segundo antes de 30 dias", Some(now + 30 * DAY - 1)),
        ("en 30 dias exactos", Some(now + 30 * DAY)),
        ("sin caducidad", None),
    ];
    let mut p = Payload::new("x", 1);
    // Orden inverso: el informe debe ordenar por urgencia.
    let mut ids: Vec<Id> = cases
        .iter()
        .rev()
        .enumerate()
        .map(|(i, (title, at))| {
            let mut e = api(title, &format!("s{i}"));
            key_mut(&mut e).expires_at = *at;
            p.add(e, now).unwrap()
        })
        .collect();
    ids.reverse();
    let r = health::audit(&p, now, 365);
    assert_eq!(r.expired, ids[..2]);
    assert_eq!(r.expiring, ids[2..5]);
    assert!(r.weak.is_empty() && r.old.is_empty() && r.reused.is_empty());
}

#[test]
fn audit_covers_reuse_and_age_of_tokens_but_not_strength() {
    let mut p = Payload::new("x", 1);
    let a = p.add(api("a", "1234"), 0).unwrap();
    let b = p.add(api("b", "1234"), 400 * DAY).unwrap();
    p.add(api("vacia", ""), 0).unwrap();
    p.add(Entry::new("n", EntryData::SecureNote(SecureNote { content: Secret::new("1234") })), 0).unwrap();
    let r = health::audit(&p, 400 * DAY, 365);
    let mut group = r.reused[0].clone();
    group.sort();
    let mut expected = vec![a, b];
    expected.sort();
    assert_eq!((r.reused.len(), group), (1, expected));
    assert_eq!(r.old, [a]);
    assert!(r.weak.is_empty());
}

#[test]
fn search_covers_new_types_without_leaking_secrets() {
    let mut p = Payload::new("x", 1);
    let k = p.add(full_key(), 1).unwrap();
    let n = p.add(Entry::new("Clave SSH", EntryData::SecureNote(SecureNote { content: Secret::new(PEM) })), 1).unwrap();
    let find = |t: &str| search::query(&p, t, &Filter::default()).iter().map(|s| s.id).collect::<Vec<_>>();
    for visible in ["openai_api", "org-123", "demo", "chat:read"] {
        assert_eq!(find(visible), [k], "{visible}");
    }
    for hidden in ["sk-proj", "refresco", "BEGIN", "nota"] {
        assert!(find(hidden).is_empty(), "{hidden}");
    }
    let only = |kind| search::query(&p, "", &Filter { kind: Some(kind), ..Default::default() });
    assert_eq!(only(EntryKind::SecureNote)[0].id, n);
    let s = &only(EntryKind::ApiKey)[0];
    assert_eq!((s.subtitle.as_str(), s.has_variable, s.expires_at), ("OpenAI", true, Some(2_000_000_000)));
    assert_eq!(s.environment.as_deref(), Some("Demo cliente"));
    let json = serde_json::to_string(&search::query(&p, "", &Filter::default())).unwrap();
    assert!(!json.contains("sk-proj") && !json.contains("refresco") && !json.contains("BEGIN"));
}

#[test]
fn debug_output_hides_new_secrets() {
    let note = Entry::new("n", EntryData::SecureNote(SecureNote { content: Secret::new(PEM) }));
    let text = format!("{:?} {note:?}", full_key());
    assert!(!text.contains("sk-proj") && !text.contains("refresco") && !text.contains("BEGIN"));
}

#[test]
fn bitwarden_notes_and_ssh_keys_become_secure_notes() {
    let data = br#"{"items":[{"type":2,"name":"Codigos","notes":"a\nb"},
      {"type":5,"name":"SSH","notes":"x","sshKey":{"privateKey":"-----BEGIN\nK","publicKey":"ssh-ed25519 A","keyFingerprint":"SHA256:z"}}]}"#;
    let r = import::parse(data).unwrap();
    let content = |i: usize| match &r.entries[i].data {
        EntryData::SecureNote(n) => n.content.expose(),
        _ => panic!(),
    };
    assert_eq!((content(0), r.entries[0].notes.expose()), ("a\nb", ""));
    assert_eq!((content(1), r.entries[1].notes.expose(), r.entries[1].custom.len()), ("-----BEGIN\nK", "x", 2));
    let csv = b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,note,N,\"l1\nl2\",,0,,,,\n";
    let r = import::parse(csv).unwrap();
    assert!(matches!(&r.entries[0].data, EntryData::SecureNote(n) if n.content.expose() == "l1\nl2"));
}

proptest! {
    #[test]
    fn multiline_notes_round_trip(content in "(?s).{0,400}", secret in any::<String>(), custom in "[a-z]{1,20}") {
        let mut p = Payload::new("x", 1);
        p.add(Entry::new("n", EntryData::SecureNote(SecureNote { content: Secret::new(&content) })), 1).unwrap();
        let mut e = api("k", &secret);
        key_mut(&mut e).environment = Environment::Custom(custom);
        p.add(e, 1).unwrap();
        let json = serde_json::to_vec(&p).unwrap();
        prop_assert_eq!(migrate::parse(&json).unwrap(), p);
    }
}
