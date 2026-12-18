//! Upper #115 relative prices and tick selection. Only fields consulted by
//! these functions are named. These are owned projections, not wire types.

use super::{FixedTickIndex, Token};
use core::num::NonZeroU64;

#[repr(C)]
pub struct PerpTicks {
    pub rows: Vec<[u8; 32]>,
    pub reserved: [u64; 7],
    pub pdi: usize,
}

#[repr(C)]
pub struct TokenPrecision {
    pub reserved: [u64; 9],
    pub size: u8,
    pub wei: u8,
    pub rest: [u8; 270],
}

#[repr(C)]
pub struct SpotTicks<'a> {
    pub pairs: Vec<[usize; 4]>,
    pub tokens: Vec<TokenPrecision>,
    pub reserved: [u64; 3],
    // Safe borrowed representation of the lookup at +72. Its internals
    // are not claimed to have the native hash table layout.
    pub fixed: FixedTickIndex<'a>,
}

impl SpotTicks<'_> {
    #[inline(never)]
    pub fn fixed_step(&self, pair: usize) -> Option<NonZeroU64> {
        let base = Token(self.pairs[pair][0] as u64);
        if self.fixed.contains(base).unwrap() {
            NonZeroU64::new(1000)
        } else {
            None
        }
    }
}
