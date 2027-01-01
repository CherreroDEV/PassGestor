use super::Generated;
use crate::rng::{Entropy, uniform_below};
use crate::{Error, Result, Secret};
use getrandom::SysRng;
use zeroize::Zeroizing;

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
pub const DEFAULT_SYMBOLS: &str = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
const AMBIGUOUS: &str = "0O1lI";

#[derive(Clone, Debug)]
pub struct PasswordOptions {
    pub length: usize,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    /// Vacio para no usar simbolos.
    pub symbols: String,
    pub exclude_ambiguous: bool,
    /// Caracteres que no deben aparecer. Se ignoran los que no se usarian de todos modos.
    pub exclude: String,
    /// Exige al menos un caracter de cada conjunto.
    pub require_each: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            symbols: DEFAULT_SYMBOLS.to_owned(),
            exclude_ambiguous: false,
            exclude: String::new(),
            require_each: true,
        }
    }
}

impl PasswordOptions {
    /// Conjuntos disjuntos, sin duplicados ni ambiguos.
    fn classes(&self) -> Result<Vec<Vec<u8>>> {
        if !(8..=128).contains(&self.length) {
            return Err(Error::InvalidInput("longitud"));
        }
        if !self.symbols.bytes().all(|b| b.is_ascii_punctuation()) {
            return Err(Error::InvalidInput("simbolos"));
        }
        if self.exclude.len() > 1024 {
            return Err(Error::InvalidInput("caracteres excluidos"));
        }
        let banned = |b: u8| {
            self.exclude.contains(char::from(b)) || (self.exclude_ambiguous && AMBIGUOUS.contains(char::from(b)))
        };
        let on = |enabled: bool, set: &'static str| if enabled { set } else { "" };
        let sets = [on(self.upper, UPPER), on(self.lower, LOWER), on(self.digits, DIGITS), &self.symbols];
        let classes: Vec<Vec<u8>> = sets
            .iter()
            .map(|set| {
                let mut c: Vec<u8> = set.bytes().filter(|b| !banned(*b)).collect();
                c.sort_unstable();
                c.dedup();
                c
            })
            .filter(|c| !c.is_empty())
            .collect();
        if classes.iter().map(Vec::len).sum::<usize>() < 2 {
            return Err(Error::InvalidInput("no quedan caracteres suficientes para elegir"));
        }
        Ok(classes)
    }
}

/// Entropia exacta en bits: `log2` del numero de contrasenas posibles, todas equiprobables.
pub fn password_entropy(options: &PasswordOptions) -> Result<f64> {
    let sizes: Vec<usize> = options.classes()?.iter().map(Vec::len).collect();
    entropy_for(&sizes, options.length, options.require_each)
}

pub(crate) fn entropy_for(sizes: &[usize], length: usize, require_each: bool) -> Result<f64> {
    let total = sizes.iter().sum::<usize>() as f64;
    let full = length as f64 * total.log2();
    if !require_each {
        return Ok(full);
    }
    // Inclusion-exclusion: fraccion de cadenas que contienen todos los conjuntos.
    let accepted: f64 = (0u32..1 << sizes.len())
        .map(|mask| {
            let missing: usize = sizes.iter().enumerate().filter(|(i, _)| (mask >> i) & 1 == 1).map(|(_, s)| s).sum();
            let sign = if mask.count_ones() % 2 == 0 { 1.0 } else { -1.0 };
            sign * ((total - missing as f64) / total).powi(length as i32)
        })
        .sum();
    if accepted < 1.0 / 1024.0 {
        return Err(Error::InvalidInput("combinacion demasiado restrictiva"));
    }
    Ok(full + accepted.log2())
}

pub fn password(options: &PasswordOptions) -> Result<Generated> {
    password_with(&mut SysRng, options)
}

pub(crate) fn password_with(rng: &mut dyn Entropy, options: &PasswordOptions) -> Result<Generated> {
    let classes = options.classes()?;
    let entropy_bits = password_entropy(options)?;
    let alphabet: Vec<u8> = classes.concat();
    let mut text = Zeroizing::new(String::with_capacity(options.length));
    loop {
        for _ in 0..options.length {
            let i = uniform_below(rng, alphabet.len() as u32)?;
            text.push(char::from(alphabet[i as usize]));
        }
        // Se descarta la cadena entera: forzar caracteres sesgaria el resultado.
        if !options.require_each || classes.iter().all(|c| text.bytes().any(|b| c.contains(&b))) {
            return Ok(Generated { value: Secret::new(&text), entropy_bits });
        }
        text.clear();
    }
}
