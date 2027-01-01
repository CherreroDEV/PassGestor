//! Uniformidad, entropia exacta y listas de palabras.
use super::*;
use crate::generator::*;
use crate::rng::uniform_below;
use getrandom::SysRng;

/// Valor critico de chi-cuadrado (Wilson-Hilferty) para alfa = 1e-6: una
/// ejecucion correcta falla por azar una vez de cada millon.
fn critical(df: f64) -> f64 {
    let k = 2.0 / (9.0 * df);
    df * (1.0 - k + 4.753 * k.sqrt()).powi(3)
}

fn chi_square(counts: &[u32]) -> f64 {
    let expected = counts.iter().map(|c| f64::from(*c)).sum::<f64>() / counts.len() as f64;
    counts.iter().map(|c| (f64::from(*c) - expected).powi(2) / expected).sum()
}

fn is_uniform(counts: &[u32]) -> bool {
    chi_square(counts) < critical(counts.len() as f64 - 1.0)
}

#[test]
fn chi_square_critical_value_is_sane() {
    // Valor exacto por integracion numerica: 172,747.
    assert!((critical(93.0) - 172.747).abs() < 0.5, "{}", critical(93.0));
}

#[test]
fn sampler_is_uniform_and_the_test_detects_modulo_bias() {
    let mut good = [0u32; 94];
    for _ in 0..940_000 {
        good[uniform_below(&mut SysRng, 94).unwrap() as usize] += 1;
    }
    assert!(is_uniform(&good), "chi2 = {}", chi_square(&good));

    // Control negativo: `byte % 94` favorece a los 68 primeros valores.
    let mut bytes = vec![0u8; 940_000];
    SysRng.fill(&mut bytes).unwrap();
    let mut biased = [0u32; 94];
    bytes.iter().for_each(|b| biased[usize::from(b % 94)] += 1);
    assert!(!is_uniform(&biased), "la prueba debe detectar el sesgo");
}

/// El sesgo de `u32 % n` es demasiado pequeno para medirlo: se comprueba que
/// los valores de la cola incompleta se descartan exactamente en el limite.
#[test]
fn rejection_happens_exactly_at_the_limit() {
    struct Script(std::vec::IntoIter<u32>);
    impl Entropy for Script {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            out.copy_from_slice(&self.0.next().ok_or(Error::Rng)?.to_le_bytes());
            Ok(())
        }
    }
    let limit = ((1u64 << 32) - (1u64 << 32) % 94) as u32;
    let mut rng = Script(vec![limit, u32::MAX, limit - 1, 0].into_iter());
    assert_eq!(uniform_below(&mut rng, 94), Ok(93), "descarta dos y acepta limit - 1");
    assert_eq!(uniform_below(&mut rng, 94), Ok(0));
    // Potencia de dos: no se descarta nada.
    assert_eq!(uniform_below(&mut Script(vec![u32::MAX].into_iter()), 64), Ok(63));
    assert!(uniform_below(&mut SysRng, 0).is_err());
    assert_eq!(uniform_below(&mut BrokenRng, 5), Err(Error::Rng));
}

/// Sin exigir conjuntos, cada posicion de la contrasena es uniforme.
#[test]
fn password_characters_are_uniform() {
    let o = PasswordOptions { length: 100, require_each: false, ..Default::default() };
    let mut counts = [0u32; 94];
    for _ in 0..3000 {
        password(&o).unwrap().value.expose().bytes().for_each(|b| counts[usize::from(b - 33)] += 1);
    }
    assert!(is_uniform(&counts), "chi2 = {}", chi_square(&counts));
}

/// Exigiendo conjuntos, todas las cadenas validas siguen siendo equiprobables.
#[test]
fn required_classes_stay_uniform_over_valid_strings() {
    // Alfabeto {!, 0..9}: con longitud 8, se agrupa por posicion del unico simbolo.
    let o = PasswordOptions { length: 8, upper: false, lower: false, symbols: "!".into(), ..Default::default() };
    let mut position = [0u32; 8];
    for _ in 0..40_000 {
        let p = password(&o).unwrap();
        let text = p.value.expose();
        assert!(text.contains('!') && text.bytes().any(|b| b.is_ascii_digit()));
        if text.matches('!').count() == 1 {
            position[text.find('!').unwrap()] += 1;
        }
    }
    assert!(is_uniform(&position), "{position:?}");
}

#[test]
fn passphrase_words_are_uniform() {
    let o = PassphraseOptions { words: 20, ..Default::default() };
    let index: std::collections::HashMap<&str, usize> =
        words(Language::Spanish).iter().enumerate().map(|(i, w)| (*w, i)).collect();
    let mut counts = vec![0u32; 7776];
    for _ in 0..10_000 {
        passphrase(&o).unwrap().value.expose().split('-').for_each(|w| counts[index[w]] += 1);
    }
    assert!(is_uniform(&counts), "chi2 = {}", chi_square(&counts));
}

#[test]
fn entropy_matches_exhaustive_enumeration() {
    fn brute(sizes: &[usize], length: usize) -> f64 {
        let class: Vec<usize> = sizes.iter().enumerate().flat_map(|(i, n)| vec![i; *n]).collect();
        let total = class.len().pow(length as u32);
        let valid = (0..total).filter(|n| {
            let mut n = *n;
            let mut seen = 0u32;
            for _ in 0..length {
                seen |= 1 << class[n % class.len()];
                n /= class.len();
            }
            seen.count_ones() as usize == sizes.len()
        });
        (valid.count() as f64).log2()
    }
    for (sizes, length) in [(&[2, 3, 1][..], 5), (&[3, 2], 6), (&[2, 2, 2, 1], 6), (&[1, 1, 1, 1], 8), (&[5], 4)] {
        let exact = entropy_for(sizes, length, true).unwrap();
        assert!((exact - brute(sizes, length)).abs() < 1e-9, "{sizes:?}");
    }
}

#[test]
fn documented_entropy_values() {
    let bits = password_entropy(&PasswordOptions::default()).unwrap();
    assert!((bits - 130.925_867).abs() < 1e-5, "{bits}");
    let phrase = PassphraseOptions::default();
    assert!((passphrase_entropy(&phrase).unwrap() - 7.0 * 7776f64.log2()).abs() < 1e-9);
    let numbered = PassphraseOptions { number: true, capitalize: true, ..phrase };
    assert!((passphrase_entropy(&numbered).unwrap() - 7.0 * 7776f64.log2() - 70f64.log2()).abs() < 1e-9);
}

#[test]
fn password_options_are_respected() {
    let o = PasswordOptions { length: 64, exclude_ambiguous: true, symbols: "!!??".into(), ..Default::default() };
    for _ in 0..200 {
        let p = password(&o).unwrap();
        let t = p.value.expose();
        assert_eq!(t.len(), 64);
        assert!(!t.contains(['0', 'O', '1', 'l', 'I']));
        assert!(t.chars().all(|c| c.is_ascii_alphanumeric() || c == '!' || c == '?'));
        assert!(t.contains(['!', '?']) && t.bytes().any(|b| b.is_ascii_digit()));
    }
    // Los simbolos repetidos no inflan la entropia.
    let single = PasswordOptions { symbols: "!?".into(), ..o.clone() };
    assert_eq!(password_entropy(&o), password_entropy(&single));
    for bad in [
        PasswordOptions { length: 7, ..o.clone() },
        PasswordOptions { length: 129, ..o.clone() },
        PasswordOptions { symbols: "ñ".into(), ..o.clone() },
        PasswordOptions { symbols: "A".into(), ..o.clone() },
        PasswordOptions { upper: false, lower: false, digits: false, symbols: String::new(), ..o },
    ] {
        assert!(password(&bad).is_err());
    }
}

#[test]
fn excluded_characters_never_appear_and_entropy_stays_exact() {
    let o = PasswordOptions { length: 32, exclude: "aeiouAEIOU0{}$ ñ".into(), ..Default::default() };
    for _ in 0..300 {
        let p = password(&o).unwrap();
        assert!(!p.value.expose().contains(['a', 'e', 'i', 'o', 'u', 'A', 'E', 'I', 'O', 'U', '0', '{', '}', '$']));
    }
    // 21 mayusculas, 21 minusculas, 9 cifras y 29 simbolos.
    let expected = entropy_for(&[21, 21, 9, 29], 32, true).unwrap();
    assert_eq!(password_entropy(&o).unwrap(), expected);
    assert!(expected < password_entropy(&PasswordOptions { length: 32, ..Default::default() }).unwrap());
    // Repetir, o excluir lo que ya no se usa, no cambia nada.
    let bits = |exclude: &str| password_entropy(&PasswordOptions { exclude: exclude.into(), ..Default::default() });
    assert_eq!(bits("aaa"), bits("a"));
    assert_eq!(bits("ñ€ "), bits(""));
}

/// Un conjunto excluido por completo deja de exigirse, en vez de impedir generar.
#[test]
fn excluding_a_whole_class_or_everything() {
    let o = PasswordOptions { exclude: "0123456789".into(), symbols: String::new(), ..Default::default() };
    for _ in 0..50 {
        assert!(password(&o).unwrap().value.expose().bytes().all(|b| b.is_ascii_alphabetic()));
    }
    let digits = PasswordOptions { upper: false, lower: false, symbols: String::new(), ..Default::default() };
    for exclude in ["0123456789", "012345678"] {
        let r = password(&PasswordOptions { exclude: exclude.into(), ..digits.clone() });
        assert!(matches!(r, Err(Error::InvalidInput(_))));
    }
    assert!(password(&PasswordOptions { exclude: "x".repeat(1025), ..Default::default() }).is_err());
}

#[test]
fn restricted_alphabet_stays_uniform() {
    let o = PasswordOptions {
        length: 100,
        require_each: false,
        exclude: "aeiou".into(),
        symbols: String::new(),
        ..Default::default()
    };
    let mut counts = std::collections::BTreeMap::new();
    for _ in 0..3000 {
        password(&o).unwrap().value.expose().bytes().for_each(|b| *counts.entry(b).or_insert(0u32) += 1);
    }
    let counts: Vec<u32> = counts.into_values().collect();
    assert_eq!(counts.len(), 57);
    assert!(is_uniform(&counts), "chi2 = {}", chi_square(&counts));
}

#[test]
fn passphrase_options_are_respected() {
    let o = PassphraseOptions { language: Language::English, words: 5, separator: '.', capitalize: true, number: true };
    for seed in 0..100 {
        let p = passphrase_with(&mut SeededRng::new(seed), &o).unwrap();
        let parts: Vec<&str> = p.value.expose().split('.').collect();
        assert_eq!(parts.len(), 5);
        assert!(parts.iter().all(|w| w.starts_with(|c: char| c.is_ascii_uppercase())));
        assert_eq!(p.value.expose().bytes().filter(u8::is_ascii_digit).count(), 1);
    }
    for bad in [
        PassphraseOptions { words: 3, ..o.clone() },
        PassphraseOptions { separator: 'a', ..o.clone() },
        PassphraseOptions { separator: '1', ..o.clone() },
        PassphraseOptions { separator: 'ñ', ..o },
    ] {
        assert!(passphrase(&bad).is_err());
    }
}

#[test]
fn generation_is_deterministic_only_with_a_seeded_rng() {
    let o = PasswordOptions::default();
    let seeded = |s| password_with(&mut SeededRng::new(s), &o).unwrap().value;
    assert!(seeded(1) == seeded(1) && seeded(1) != seeded(2));
    assert!(password(&o).unwrap().value != password(&o).unwrap().value);
    assert!(password_with(&mut BrokenRng, &o).is_err());
}

#[test]
fn word_lists_are_intact() {
    let lists = [
        (
            include_bytes!("../../wordlists/es.txt").as_slice(),
            Language::Spanish,
            7776,
            "a3ee40dff601ba7c711054ca9a67c7305c9e3c7db86b82d9cbaa982a6b294eaf",
        ),
        (
            include_bytes!("../../wordlists/en.txt").as_slice(),
            Language::English,
            7772,
            "18586c092f641ecd1a471dd6ab35618ab69f0aa7483486424f7caf0996d06259",
        ),
    ];
    for (raw, language, count, hash) in lists {
        assert_eq!(data_encoding::HEXLOWER.encode(&Sha256::digest(raw)), hash);
        let list = words(language);
        assert_eq!(list.len(), count);
        assert!(list.iter().all(|w| (3..=15).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase())));
        // Ordenada: basta comparar vecinas para descartar duplicados y prefijos.
        assert!(list.windows(2).all(|w| w[0] < w[1] && !w[1].starts_with(w[0])));
    }
}
