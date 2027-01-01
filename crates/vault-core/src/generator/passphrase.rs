use super::Generated;
use crate::rng::{Entropy, uniform_below};
use crate::{Error, Result, Secret};
use getrandom::SysRng;
use std::sync::LazyLock;
use zeroize::Zeroizing;

static ES: LazyLock<Vec<&str>> = LazyLock::new(|| include_str!("../../wordlists/es.txt").lines().collect());
static EN: LazyLock<Vec<&str>> = LazyLock::new(|| include_str!("../../wordlists/en.txt").lines().collect());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    Spanish,
    English,
}

pub fn words(language: Language) -> &'static [&'static str] {
    match language {
        Language::Spanish => &ES,
        Language::English => &EN,
    }
}

#[derive(Clone, Debug)]
pub struct PassphraseOptions {
    pub language: Language,
    pub words: usize,
    /// Obligatorio: sin el, frases distintas podrian escribirse igual.
    pub separator: char,
    /// Fija, no aleatoria: aporta 0 bits.
    pub capitalize: bool,
    /// Anade un digito aleatorio al final de una palabra aleatoria.
    pub number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self { language: Language::Spanish, words: 7, separator: '-', capitalize: false, number: false }
    }
}

pub fn passphrase_entropy(o: &PassphraseOptions) -> Result<f64> {
    if !(4..=20).contains(&o.words) {
        return Err(Error::InvalidInput("numero de palabras"));
    }
    if !(o.separator == ' ' || o.separator.is_ascii_punctuation()) {
        return Err(Error::InvalidInput("separador"));
    }
    let count = o.words as f64;
    let number = if o.number { (10.0 * count).log2() } else { 0.0 };
    Ok(count * (words(o.language).len() as f64).log2() + number)
}

pub fn passphrase(options: &PassphraseOptions) -> Result<Generated> {
    passphrase_with(&mut SysRng, options)
}

pub(crate) fn passphrase_with(rng: &mut dyn Entropy, o: &PassphraseOptions) -> Result<Generated> {
    let entropy_bits = passphrase_entropy(o)?;
    let list = words(o.language);
    let numbered = match o.number {
        true => Some((uniform_below(rng, o.words as u32)? as usize, uniform_below(rng, 10)?)),
        false => None,
    };
    // Ninguna palabra supera 15 letras: la capacidad evita reubicaciones.
    let mut text = Zeroizing::new(String::with_capacity(o.words * 17));
    for i in 0..o.words {
        if i > 0 {
            text.push(o.separator);
        }
        let word = list[uniform_below(rng, list.len() as u32)? as usize];
        let (first, rest) = word.split_at(1);
        text.push_str(if o.capitalize { "" } else { first });
        if o.capitalize {
            text.extend(first.chars().map(|c| c.to_ascii_uppercase()));
        }
        text.push_str(rest);
        if let Some((_, digit)) = numbered.filter(|(at, _)| *at == i) {
            text.extend(char::from_digit(digit, 10));
        }
    }
    Ok(Generated { value: Secret::new(&text), entropy_bits })
}
