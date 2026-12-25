#![forbid(unsafe_code)]
//! Text forms of signed notionals and spot pairs.

use std::fmt;
use std::hint::black_box;

pub const SPOT_BASE: usize = 100_000_000;

/// Signed perp notional.
pub struct PerpNtli(pub i64);

const NAME: &str = "Ntli";
static KIND: &str = "Perp";

impl fmt::Debug for PerpNtli {
    /// Target 0x46a69d0 (196 B).
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = NAME;
        write!(f, "{}({}", name, { self.0 })?;
        write!(f, ", {}", KIND)?;
        write!(f, ")")
    }
}

pub struct Coin(pub String);

/// Target `0x46aa470` (246 B).
#[inline(never)]
pub fn spot_name_46aa470(asset: usize) -> Coin {
    if asset == 0 {
        return Coin("PURR/USDC".into());
    }
    let text = if asset < SPOT_BASE {
        format!("{}{}", '@', asset)
    } else {
        format!("{}{}", '#', asset - SPOT_BASE)
    };
    Coin(text)
}

#[inline(never)]
pub fn anchor() {
    black_box(&PerpNtli(black_box(1)) as &dyn fmt::Debug);
    black_box(spot_name_46aa470 as fn(usize) -> Coin);
}
