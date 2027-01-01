//! Grupos N:M, vista por correo, filtros y migracion desde el esquema 2.
use super::*;
use crate::model::*;
use crate::search::{self, EmailCount, Filter};
use crate::vault::{new_keys, open_with_dek, seal};
use crate::{Secret, migrate};
use proptest::prelude::*;

fn vault() -> (Payload, [Id; 4], [Id; 2]) {
    let mut p = Payload::new("x", 1);
    let account = |title: &str, user: &str| {
        let mut e = login(title);
        login_mut(&mut e).username = user.into();
        e
    };
    let key = |title: &str, environment| {
        let mut k = ApiKey::default();
        k.environment = environment;
        Entry::new(title, EntryData::ApiKey(k))
    };
    let entries = [
        p.add(account("Panel", "Ana@Example.com "), 1).unwrap(),
        p.add(key("Token dev", Environment::Dev), 1).unwrap(),
        p.add(key("Token prod", Environment::Prod), 1).unwrap(),
        p.add(account("Foro", " ana@example.com"), 1).unwrap(),
    ];
    let groups = [
        p.add_group(" Proyecto ", " Web ", GroupColor::Blue).unwrap(),
        p.add_group("Personal", "", GroupColor::None).unwrap(),
    ];
    p.set_entry_groups(entries[0], vec![groups[0], groups[1]]).unwrap();
    p.set_entry_groups(entries[1], vec![groups[0]]).unwrap();
    p.set_entry_groups(entries[2], vec![groups[0]]).unwrap();
    (p, entries, groups)
}

fn find(p: &Payload, text: &str, filter: &Filter) -> Vec<String> {
    search::query(p, text, filter).into_iter().map(|s| s.title).collect()
}

#[test]
fn an_entry_can_belong_to_several_groups_without_duplicating() {
    let (p, entries, groups) = vault();
    assert_eq!(p.entries.len(), 4);
    assert_eq!(p.entry(entries[0]).unwrap().groups, groups);
    let by = |g| find(&p, "", &Filter { group: Some(g), ..Default::default() });
    assert_eq!(by(groups[0]), ["Panel", "Token dev", "Token prod"]);
    assert_eq!(by(groups[1]), ["Panel"]);
    assert_eq!(find(&p, "", &Filter { ungrouped: true, ..Default::default() }), ["Foro"]);
    let o = search::overview(&p);
    let counts: Vec<_> = o.groups.iter().map(|g| (g.name.as_str(), g.description.as_str(), g.count)).collect();
    assert_eq!(counts, [("Proyecto", "Web", 3), ("Personal", "", 1)]);
    assert_eq!(o.ungrouped, 1);
}

#[test]
fn search_and_filters_combine_inside_a_group() {
    let (p, _, groups) = vault();
    let inside = |f: Filter| Filter { group: Some(groups[0]), ..f };
    assert_eq!(find(&p, "token", &inside(Filter::default())), ["Token dev", "Token prod"]);
    assert_eq!(find(&p, "", &inside(Filter { kind: Some(EntryKind::Login), ..Default::default() })), ["Panel"]);
    assert_eq!(
        find(&p, "", &inside(Filter { environment: Some("prod".into()), ..Default::default() })),
        ["Token prod"]
    );
    assert!(find(&p, "foro", &inside(Filter::default())).is_empty());
    let none = Filter { kind: Some(EntryKind::Login), environment: Some("prod".into()), ..Default::default() };
    assert!(find(&p, "", &none).is_empty());
    assert_eq!(search::overview(&p).environments, ["dev", "prod"]);
}

#[test]
fn removing_a_group_never_removes_entries() {
    let (mut p, entries, groups) = vault();
    let before = p.clone();
    p.remove_group(groups[0]).unwrap();
    assert_eq!(p.entries.len(), 4);
    assert_eq!(p.entry(entries[0]).unwrap().groups, [groups[1]], "conserva el otro grupo");
    assert!(p.entry(entries[1]).unwrap().groups.is_empty());
    for (old, new) in before.entries.iter().zip(&p.entries) {
        let mut old = old.clone();
        old.groups.clone_from(&new.groups);
        assert_eq!(old, *new, "solo cambia la asociacion");
    }
    p.validate().unwrap();
    assert_eq!(p.remove_group(groups[0]), Err(Error::NotFound));
}

#[test]
fn removing_an_entry_keeps_its_groups() {
    let (mut p, entries, _) = vault();
    p.remove(entries[0]).unwrap();
    assert_eq!(search::overview(&p).groups.iter().map(|g| g.count).collect::<Vec<_>>(), [2, 0]);
}

#[test]
fn groups_can_be_renamed_and_reordered() {
    let (mut p, _, [a, b]) = vault();
    p.update_group(a, "proyecto", "otra", GroupColor::Red).unwrap();
    assert_eq!(
        (p.groups[0].name.as_str(), p.groups[0].color),
        ("proyecto", GroupColor::Red),
        "puede cambiar su propia caja"
    );
    p.reorder_groups(&[b, a]).unwrap();
    assert_eq!(p.groups.iter().map(|g| g.id).collect::<Vec<_>>(), [b, a]);
    let before = p.clone();
    for bad in [vec![], vec![a], vec![a, a], vec![a, Id::random().unwrap()], vec![a, b, a]] {
        assert!(p.reorder_groups(&bad).is_err());
    }
    assert_eq!(p, before);
}

#[test]
fn invalid_groups_are_refused() {
    let (mut p, entries, [a, _]) = vault();
    for bad in ["", "   ", "personal", "PERSONAL ", &"x".repeat(201)] {
        assert!(p.add_group(bad, "", GroupColor::None).is_err(), "{bad}");
        assert!(p.update_group(a, bad, "", GroupColor::None).is_err(), "{bad}");
    }
    assert_eq!(p.update_group(Id::random().unwrap(), "otro", "", GroupColor::None), Err(Error::NotFound));
    for bad in [vec![a, a], vec![Id::random().unwrap()]] {
        let mut q = p.clone();
        q.set_entry_groups(entries[0], bad).unwrap();
        assert!(q.validate().is_err(), "ni repetidos ni inexistentes");
    }
}

#[test]
fn organizing_is_not_a_modification() {
    let (mut p, entries, [a, _]) = vault();
    let before = p.entry(entries[3]).unwrap().modified_at;
    p.set_entry_groups(entries[3], vec![a]).unwrap();
    assert_eq!(p.entry(entries[3]).unwrap().modified_at, before);
}

#[test]
fn email_view_is_normalized_and_counted() {
    let mut p = Payload::new("x", 1);
    for user in [
        "Ana@Example.com",
        " ana@example.com ",
        "ANA@EXAMPLE.COM",
        "leo@example.org",
        "ÁNGEL@example.com",
        "ángel@example.com",
        "ana",
        "@ana",
        "ana@",
        "ana@localhost",
        "a@b@c.com",
        "a b@c.com",
        "ana@.com",
        "ana@example.",
        "",
    ] {
        let mut e = login(user);
        login_mut(&mut e).username = user.into();
        p.add(e, 1).unwrap();
    }
    // El identificador de una clave de API no es un campo de usuario.
    let mut k = ApiKey::default();
    k.key_id = "ana@example.com".into();
    p.add(Entry::new("api", EntryData::ApiKey(k)), 1).unwrap();
    let count = |email: &str, count| EmailCount { email: email.into(), count };
    let emails = search::overview(&p).emails;
    assert_eq!(emails, [count("ana@example.com", 3), count("ángel@example.com", 2), count("leo@example.org", 1)]);
    for e in emails {
        let filter = Filter { email: Some(e.email), ..Default::default() };
        assert_eq!(search::query(&p, "", &filter).len(), e.count, "el contador coincide con el filtro");
    }
}

#[test]
fn groups_survive_save_export_and_password_change() {
    let f = Fixture::new();
    let mut s = f.create();
    let (sample, ..) = vault();
    s.transact(|p| {
        p.groups.clone_from(&sample.groups);
        p.entries.clone_from(&sample.entries);
        Ok(())
    })
    .unwrap();
    s.change_password(&pw(PASSWORD), &pw(OTHER)).unwrap();
    let out = f._dir.path().join("copia.vault");
    s.export(&out, &pw(OTHER), &pw(PASSWORD)).unwrap();
    drop(s);
    let copy = Session::open(Arc::new(StdFs), &out, &pw(PASSWORD)).unwrap();
    for p in [f.open(OTHER).unwrap().payload(), copy.payload()] {
        assert_eq!((&p.groups, &p.entries), (&sample.groups, &sample.entries));
    }
    // Un cambio invalido no se guarda ni altera la sesion.
    let mut s = f.open(OTHER).unwrap();
    let before = f.bytes();
    assert!(s.transact(|p| p.set_entry_groups(sample.entries[0].id, vec![Id::default()])).is_err());
    assert_eq!((f.bytes(), &s.payload().entries), (before, &sample.entries));
}

/// Nombres, descripciones y asignaciones solo existen dentro del cifrado, y la
/// cabecera no cambia de tamano ni de forma por tener grupos.
#[test]
fn groups_are_never_readable_in_the_file() {
    let (header, dek, _) = new_keys(&mut SeededRng::new(1), [1; 16], &pw(PASSWORD), CHEAP, false).unwrap();
    let (with, _, groups) = vault();
    let (_, file) = seal(&mut SeededRng::new(2), &header, &dek, &with).unwrap();
    let id = groups[0].to_string();
    for text in ["Proyecto", "Personal", "example.com", id.as_str()] {
        assert!(!file.windows(text.len()).any(|w| w.eq_ignore_ascii_case(text.as_bytes())), "{text}");
    }
    let (_, empty) = seal(&mut SeededRng::new(2), &header, &dek, &Payload::new("x", 1)).unwrap();
    assert_eq!(file[..320], empty[..320], "misma cabecera con y sin grupos");
    assert_eq!(open_with_dek(file, &dek).unwrap().1, with);
}

const V2: &str = r#"{"schema":2,"revision":7,"name":"Dos","created_at":1,"modified_at":2,
  "security":{"autolock_secs":60,"clipboard_secs":10,"lock_on_minimize":false,"block_capture":true},
  "entries":[{"id":"000102030405060708090a0b0c0d0e0f","title":"API","category":"c","tags":["t"],"notes":"n",
  "favorite":true,"created_at":5,"modified_at":6,"custom":[],"data":{"api_key":{"provider":"P","environment":"prod",
  "variable":"V","key_id":"k","secret":"s","refresh_token":"","scopes":["r"],"expires_at":9,"secret_changed_at":4,
  "history":[{"key_id":"v","secret":"viejo","refresh_token":"","replaced_at":3}]}}}]}"#;

#[test]
fn schema_2_is_migrated_without_loss() {
    let p = migrate::parse(V2.as_bytes()).unwrap();
    assert_eq!((p.schema, p.revision, p.groups.len()), (SCHEMA, 7, 0));
    // Salvo el esquema y los campos nuevos, el JSON es identico al original.
    let mut now = serde_json::to_value(&p).unwrap();
    now["schema"] = 2.into();
    assert!(now.as_object_mut().unwrap().remove("groups").is_some());
    assert!(now["entries"][0].as_object_mut().unwrap().remove("groups").is_some());
    assert_eq!(now, serde_json::from_str::<serde_json::Value>(V2).unwrap());
}

/// Cada esquema admite exactamente sus campos: nada se ignora en silencio.
#[test]
fn schemas_do_not_mix() {
    let with_groups = V2.replace("\"entries\":", "\"groups\":[],\"entries\":");
    assert_eq!(migrate::parse(with_groups.as_bytes()).unwrap_err(), Error::MalformedPayload);
    let claims_3 = V2.replace("\"schema\":2", "\"schema\":3");
    assert_eq!(migrate::parse(claims_3.as_bytes()).unwrap_err(), Error::MalformedPayload);
}

proptest! {
    /// Cualquier secuencia de operaciones deja una boveda valida y sin perder entradas.
    #[test]
    fn any_sequence_of_operations_stays_consistent(ops in proptest::collection::vec((0u8..5, 0usize..6, 0usize..6), 0..60)) {
        let mut p = Payload::new("x", 1);
        for i in 0..4 {
            p.add(login(&format!("e{i}")), 1).unwrap();
        }
        for (i, (op, a, b)) in ops.into_iter().enumerate() {
            let group = p.groups.get(a).map(|g| g.id);
            let entry = p.entries[b % 4].id;
            match (op, group) {
                (0, _) => drop(p.add_group(&format!("g{i}"), "", GroupColor::None).unwrap()),
                (1, Some(g)) => p.remove_group(g).unwrap(),
                (2, Some(g)) => {
                    let mut list = p.entry(entry).unwrap().groups.clone();
                    if !list.contains(&g) { list.push(g); }
                    p.set_entry_groups(entry, list).unwrap();
                }
                (3, _) => {
                    let mut order: Vec<Id> = p.groups.iter().map(|g| g.id).collect();
                    let n = order.len().max(1);
                    order.rotate_left(a % n);
                    p.reorder_groups(&order).unwrap();
                }
                (4, Some(g)) => p.update_group(g, &format!("r{i}"), "d", GroupColor::Pink).unwrap(),
                _ => {}
            }
            prop_assert!(p.validate().is_ok());
            prop_assert_eq!(p.entries.len(), 4);
        }
        let assigned: usize = p.entries.iter().map(|e| e.groups.len()).sum();
        prop_assert_eq!(search::overview(&p).groups.iter().map(|g| g.count).sum::<usize>(), assigned);
    }
}

#[test]
fn secrets_stay_out_of_the_overview() {
    let (mut p, entries, _) = vault();
    p.update(entries[0], 2, |e| login_mut(e).password = Secret::new("CLAVESECRETA")).unwrap();
    assert!(!serde_json::to_string(&search::overview(&p)).unwrap().contains("CLAVESECRETA"));
}
