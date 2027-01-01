use crate::{Error, Result};
use getrandom::SysRng;
use rand_core::TryRng;

/// Fuente de aleatoriedad. En produccion solo existe la del sistema operativo.
pub(crate) trait Entropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<()>;
}

impl Entropy for SysRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        self.try_fill_bytes(out).map_err(|_| Error::Rng)
    }
}

pub(crate) fn array<const N: usize>(rng: &mut dyn Entropy) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    rng.fill(&mut out)?;
    Ok(out)
}

/// Entero uniforme en `[0, n)` por rechazo: descarta la cola incompleta de
/// `2^32` para que ningun resto sea mas probable que otro.
pub(crate) fn uniform_below(rng: &mut dyn Entropy, n: u32) -> Result<u32> {
    if n == 0 {
        return Err(Error::InvalidInput("rango vacio"));
    }
    const SPAN: u64 = 1 << 32;
    let limit = SPAN - SPAN % u64::from(n);
    loop {
        let x = u32::from_le_bytes(array(rng)?);
        if u64::from(x) < limit {
            return Ok(x % n);
        }
    }
}
