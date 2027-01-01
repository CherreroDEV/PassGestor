//! Vectores oficiales de cada primitiva.
use crate::model::TotpAlgorithm::{self, Sha1, Sha256, Sha512};
use crate::model::TotpConfig;
use crate::totp::hotp;
use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use data_encoding::{BASE32_NOPAD, HEXLOWER};

fn hex(s: &str) -> Vec<u8> {
    HEXLOWER.decode(s.as_bytes()).unwrap()
}

/// RFC 9106, seccion 5.3.
#[test]
fn argon2id_rfc9106() {
    let mut builder = ParamsBuilder::new();
    builder.m_cost(32).t_cost(3).p_cost(4).output_len(32).data(AssociatedData::new(&[4; 12]).unwrap());
    let params = builder.build().unwrap();
    let argon = Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0; 32];
    argon.hash_password_into(&[1; 32], &[2; 16], &mut out).unwrap();
    assert_eq!(HEXLOWER.encode(&out), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
}

/// draft-irtf-cfrg-xchacha-03, apendice A.3.1.
#[test]
fn xchacha20poly1305_irtf() {
    let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
    let nonce: [u8; 24] = std::array::from_fn(|i| 0x40 + i as u8);
    let mut data = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the \
future, sunscreen would be it."
        .to_vec();
    let tag = XChaCha20Poly1305::new(&key.into())
        .encrypt_inout_detached(&XNonce::from(nonce), &hex("50515253c0c1c2c3c4c5c6c7"), data.as_mut_slice().into())
        .unwrap();
    assert_eq!(
        HEXLOWER.encode(&data),
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
21f9664c97637da9768812f615c68b13b52e"
    );
    assert_eq!(HEXLOWER.encode(&tag), "c0875924c1c7987947deafd8780acf49");
}

/// RFC 4226, apendice D.
#[test]
fn hotp_rfc4226() {
    let expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
    for (counter, code) in expected.iter().enumerate() {
        assert_eq!(hotp(b"12345678901234567890", counter as u64, Sha1, 6).unwrap().expose(), *code);
    }
}

/// RFC 6238, apendice B: los 18 vectores.
#[test]
fn totp_rfc6238() {
    let seed = b"1234567890123456789012345678901234567890123456789012345678901234";
    let cases: [(TotpAlgorithm, usize, [&str; 6]); 3] = [
        (Sha1, 20, ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"]),
        (Sha256, 32, ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"]),
        (Sha512, 64, ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"]),
    ];
    let times = [59, 1_111_111_109, 1_111_111_111, 1_234_567_890, 2_000_000_000, 20_000_000_000];
    for (algorithm, len, codes) in cases {
        let secret = crate::Secret::new(&BASE32_NOPAD.encode(&seed[..len]));
        let config = TotpConfig { secret, algorithm, digits: 8, period: 30 };
        for (time, code) in times.iter().zip(codes) {
            assert_eq!(config.code_at(*time).unwrap().code.expose(), code, "{algorithm:?} t={time}");
        }
    }
}
