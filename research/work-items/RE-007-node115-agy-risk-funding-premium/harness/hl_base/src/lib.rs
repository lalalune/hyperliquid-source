// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::num::NonZeroU64;

const fn make_pow10<const N: usize>() -> [f64; N] {
    let mut t = [0.0f64; N];
    let mut v = 1.0f64;
    let mut i = 0;
    while i < N {
        t[i] = v;
        v *= 10.0;
        i += 1;
    }
    t
}

pub const POW10_B: [f64; 257] = make_pow10();

#[repr(C)]
pub struct AssetInfo {
    pub pad: [u8; 0x1d],
    pub sz_decimals: u8,
    pub pad2: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub universe: Vec<AssetInfo>,
    pub pad: [u64; 7],
    pub pdi: usize,
}

impl PerpMeta {
    #[inline]
    pub fn sz_decimals(&self, asset: usize) -> u8 {
        let info = if asset / 10000 == self.pdi {
            self.universe.get(asset % 10000)
        } else {
            None
        };
        info.unwrap().sz_decimals
    }
}

#[inline]
pub fn px_to_f(raw: NonZeroU64, asset: usize, meta: &PerpMeta) -> f64 {
    let d = 6u8 - meta.sz_decimals(asset);
    (raw.get() as f64) / POW10_B[d as usize]
}
