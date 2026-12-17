#![forbid(unsafe_code)]
//! Reject a spot price too far from the reference price.

use std::hint::black_box;

use crate::convert::SpotMeta;
use crate::smallmap::SmallMap;

#[repr(C)]
pub struct Ledger {
    pub pad00: [u64; 2],
    pub meta: SpotMeta, // +0x10
    pub pad40: [u64; 87],
    pub(crate) banded: SmallMap<bool>, // +0x2f8
}

/// Boundary for the GOT slot `0x64e7168` (body not modelled).
#[inline(never)]
pub fn reference_px(meta: &SpotMeta, token: usize) -> u64 {
    black_box((meta as *const _ as usize, token));
    black_box(1)
}

/// Target `0x3c0fe80` (379 B).
#[inline(never)]
pub fn within_band_3c0fe80(ledger: &Ledger, _unused: u64, spot: usize, sell: bool, px: u64) -> bool {
    let [base, quote] = ledger.meta.spot_infos[spot].tokens;
    if quote != 0 {
        return true;
    }
    if !ledger.banded.has(base) { return true }
    let reference = reference_px(&ledger.meta, base);
    let mut deviation = px as f64 / reference as f64 - 1.0;
    if sell {
        deviation = -deviation;
    }
    deviation <= 0.2
}

#[inline(never)]
pub fn anchor() {
    black_box(reference_px as fn(&SpotMeta, usize) -> u64);
    black_box(within_band_3c0fe80 as fn(&Ledger, u64, usize, bool, u64) -> bool);
}
