//! TOTP, entradas, busqueda, auditoria e importacion.
use super::*;
use crate::import::{self, Format};
use crate::model::*;
use crate::{Secret, health, search};
use proptest::prelude::*;

#[test]
fn totp_parsing() {
    let plain = TotpConfig::parse(" jbsw y3dp-ehpk3pxp ").unwrap();
    assert_eq!(plain.secret.expose(), "JBSWY3DPEHPK3PXP");
    assert!(plain.is_short());
    let uri = "otpauth://totp/Banco:ana?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Banco&algorithm=SHA1&digits=8&period=30";
    let config = TotpConfig::parse(uri).unwrap();
    let code = config.code_at(59).unwrap();
    assert_eq!((code.code.expose(), code.remaining, code.period), ("94287082", 1, 30));
    for bad in [
        "",
        "no base32!",
        "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/x",
        "otpauth://totp/x?digits=6",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
    ] {
        assert!(TotpConfig::parse(bad).is_err(), "{bad}");
    }
}

fn payload_with(items: &[(&str, &str, PasswordOrigin, u64)]) -> (Payload, Vec<Id>) {
    let mut p = Payload::new("x", 0);
    let ids = items
        .iter()
        .map(|(title, password, origin, at)| {
            let mut e = login(title);
            let l = login_mut(&mut e);
            l.password = Secret::new(password);
            l.password_origin = *origin;
            p.add(e, *at).unwrap()
        })
        .collect();
    (p, ids)
}

#[test]
fn password_changes_go_to_history() {
    let (mut p, ids) = payload_with(&[("a", "v0", PasswordOrigin::Manual, 10)]);
    p.update(ids[0], 20, |e| e.title = "b".into()).unwrap();
    let e = p.entry(ids[0]).unwrap();
    assert_eq!(
        (login_ref(e).history.len(), login_ref(e).password_changed_at, e.modified_at, e.created_at),
        (0, 10, 20, 10)
    );
    for i in 1..=25u64 {
        p.update(ids[0], 20 + i, |e| login_mut(e).password = Secret::new(&format!("v{i}"))).unwrap();
    }
    let e = p.entry(ids[0]).unwrap();
    let l = login_ref(e);
    assert_eq!(l.history.len(), MAX_HISTORY);
    assert_eq!((l.history[0].password.expose(), l.history[0].replaced_at, l.password_changed_at), ("v24", 45, 45));
    p.remove(ids[0]).unwrap();
    assert_eq!(p.remove(ids[0]), Err(Error::NotFound));
}

#[test]
fn invalid_content_is_never_saved() {
    let f = Fixture::new();
    let mut s = f.create();
    let before = f.bytes();
    let too_long = "x".repeat(5000);
    assert!(s.transact(|p| p.add(login(&too_long), 1)).is_err());
    assert!(
        s.transact(|p| {
            p.security.autolock_secs = 0;
            Ok(())
        })
        .is_err()
    );
    assert!(
        s.transact(|p| {
            p.security.clipboard_secs = 9999;
            Ok(())
        })
        .is_err()
    );
    assert!(
        s.transact(|p| {
            let e = Entry::default();
            p.entries = vec![e.clone(), e];
            Ok(())
        })
        .is_err()
    );
    assert_eq!(f.bytes(), before);
    assert!(s.payload().entries.is_empty());
}

#[test]
fn search_ignores_case_and_accents_and_never_matches_secrets() {
    let (mut p, ids) = payload_with(&[
        ("Banco Córdoba", "clavesecreta", PasswordOrigin::Manual, 0),
        ("Correo", "x", PasswordOrigin::Manual, 0),
    ]);
    p.update(ids[1], 1, |e| {
        e.favorite = true;
        e.tags = vec!["trabajo".into()];
        e.notes = Secret::new("notaprivada");
        login_mut(e).urls = vec!["https://mail.example".into()];
    })
    .unwrap();
    let find = |t: &str| search::query(&p, t, &search::Filter::default()).iter().map(|s| s.id).collect::<Vec<_>>();
    assert_eq!(find("cordoba BANCO"), [ids[0]]);
    assert_eq!(find("example trabajo"), [ids[1]]);
    assert_eq!(find(""), [ids[0], ids[1]]);
    assert!(find("clavesecreta").is_empty() && find("notaprivada").is_empty());
    let favorites = search::Filter { favorites: true, tag: Some("trabajo".into()), ..Default::default() };
    assert_eq!(search::query(&p, "", &favorites).len(), 1);
    let json = serde_json::to_string(&search::query(&p, "", &search::Filter::default())).unwrap();
    assert!(!json.contains("clavesecreta") && !json.contains("notaprivada"));
}

#[test]
fn health_audit() {
    let strong = PasswordOrigin::Generated { entropy_bits: 130.0 };
    let (p, ids) = payload_with(&[
        ("a", "kV9#mQ2$xL7!pR4z", strong, 1000 * 86_400),
        ("b", "kV9#mQ2$xL7!pR4z", PasswordOrigin::Manual, 1000 * 86_400),
        ("c", "password1", PasswordOrigin::Manual, 1000 * 86_400),
        ("d", "zzzzzzzz", PasswordOrigin::Generated { entropy_bits: 40.0 }, 1000 * 86_400),
        ("e", "Tq8&wN3*bY6^cH1m", strong, 100 * 86_400),
        ("f", "", PasswordOrigin::Manual, 0),
    ]);
    let r = health::audit(&p, 1001 * 86_400, 365);
    let mut group = vec![ids[0], ids[1]];
    let found = r
        .reused
        .iter()
        .map(|g| {
            let mut g = g.clone();
            g.sort();
            g
        })
        .collect::<Vec<_>>();
    group.sort();
    assert_eq!(found, [group]);
    assert_eq!(r.weak, [ids[2], ids[3]]);
    assert_eq!(r.old, [ids[4]]);
}

#[test]
fn bitwarden_json_import() {
    let data = br#"{"encrypted":false,"folders":[{"id":"f1","name":"Trabajo"}],"items":[
      {"type":1,"name":"Correo","notes":"nota","favorite":true,"folderId":"f1",
       "login":{"username":"ana","password":"p\"w\\1","totp":"JBSWY3DPEHPK3PXP","uris":[{"match":null,"uri":"https://a.example"}]},
       "fields":[{"name":"PIN","value":"1234","type":1},{"name":"Plan","value":"pro","type":0}],
       "passwordHistory":[{"lastUsedDate":"2024-01-01T00:00:00Z","password":"vieja"}]},
      {"type":2,"name":"Nota","notes":"texto","secureNote":{"type":0}},
      {"type":1,"name":"Steam","login":{"totp":"steam://ABC"}},
      {"type":3,"name":"Tarjeta","card":{"number":"4111"}}]}"#;
    let r = import::parse(data).unwrap();
    assert_eq!((r.format, r.entries.len(), r.skipped, r.invalid_totp), (Format::BitwardenJson, 3, 1, 1));
    let e = &r.entries[0];
    assert_eq!(
        (e.title.as_str(), login_ref(e).username.as_str(), e.category.as_str(), e.favorite),
        ("Correo", "ana", "Trabajo", true)
    );
    assert_eq!(
        (login_ref(e).password.expose(), e.notes.expose(), login_ref(e).urls[0].as_str()),
        ("p\"w\\1", "nota", "https://a.example")
    );
    assert!(login_ref(e).totp.is_some() && e.custom[0].hidden && !e.custom[1].hidden);
    assert_eq!(login_ref(e).history[0].password.expose(), "vieja");
    assert_eq!(r.entries[2].custom[0].value.expose(), "steam://ABC", "el TOTP no reconocido se conserva");
    assert_eq!(import::parse(br#"{"encrypted":true,"data":"x"}"#).unwrap_err(), Error::EncryptedImport);
}

#[test]
fn csv_imports() {
    let keepassxc = "\u{feff}\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
\"Raiz/Banca\",\"Banco\",\"ana\",\"a,\"\"b\"\"\nc\",\"https://b.example\",\"n\",\"JBSWY3DPEHPK3PXP\",\"0\",\"x\",\"y\"\n";
    let r = import::parse(keepassxc.as_bytes()).unwrap();
    assert_eq!((r.format, r.entries.len()), (Format::KeePassCsv, 1));
    let e = &r.entries[0];
    assert_eq!((e.category.as_str(), login_ref(e).password.expose()), ("Raiz/Banca", "a,\"b\"\nc"));
    assert!(login_ref(e).totp.is_some() && e.custom.is_empty());

    let keepass1 = b"\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\",\"Extra\"\n\"Foro\",\"leo\",\"pw\",\"http://f.example\",\"c\",\"dato\"\n";
    let e = &import::parse(keepass1).unwrap().entries[0];
    assert_eq!((e.title.as_str(), login_ref(e).username.as_str(), e.notes.expose()), ("Foro", "leo", "c"));
    assert_eq!(
        (e.custom[0].label.as_str(), e.custom[0].value.expose()),
        ("Extra", "dato"),
        "columna desconocida conservada"
    );

    let bitwarden =
        b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
T,1,login,Web,,\"PIN: 12\",0,\"https://a.example,https://b.example\",ana,pw,\n,,card,Visa,,,0,,,,\n";
    let r = import::parse(bitwarden).unwrap();
    assert_eq!((r.format, r.entries.len(), r.skipped), (Format::BitwardenCsv, 1, 1));
    assert_eq!(
        (login_ref(&r.entries[0]).urls.len(), r.entries[0].favorite, r.entries[0].custom[0].label.as_str()),
        (2, true, "PIN")
    );

    for bad in [&b""[..], b"  ", b"a,b\n1,2\n", b"{}", b"{\"items\":5}", b"[1]", &[0xff; 50]] {
        assert!(import::parse(bad).is_err());
    }
}

#[test]
fn imported_entries_can_be_saved() {
    let f = Fixture::new();
    let mut s = f.create();
    let import = import::parse(b"Title,Password\na,1\nb,2\n").unwrap();
    s.transact(|p| import.entries.into_iter().try_for_each(|e| p.add(e, 5).map(drop))).unwrap();
    drop(s);
    assert_eq!(f.open(PASSWORD).unwrap().payload().entries.len(), 2);
}

proptest! {
    #[test]
    fn importing_arbitrary_data_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512), text in "[{\\[\"a-z:,\n ]{0,200}") {
        let _ = import::parse(&data);
        let _ = import::parse(text.as_bytes());
        let _ = import::parse(format!("Title,Password,TOTP\n{text}").as_bytes());
        let _ = TotpConfig::parse(&text);
        let _ = TotpConfig::parse(&format!("otpauth://totp/{text}"));
    }
}
