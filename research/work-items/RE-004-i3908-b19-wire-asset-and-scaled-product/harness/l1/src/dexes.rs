//! Perp dex rows.

use crate::err::L1Err;

/// Dex row (0x510 B).
#[repr(C)]
pub struct Dex {
    pub infos: Vec<[u64; 10]>, // +0x00
    pub pad18: [u64; 159],     // +0x18
}

pub struct Dexes(pub Vec<Dex>);

impl Dexes {
    pub fn get(&self, dex: usize) -> Result<&Dex, L1Err> {
        self.0.get(dex).ok_or(L1Err::NoDex)
    }

    /// Further harness user of `get`; it models no target function.
    pub fn info(&self, asset: usize) -> Option<&[u64; 10]> {
        self.get(asset / 10_000).ok()?.infos.get(asset % 10_000)
    }
}
