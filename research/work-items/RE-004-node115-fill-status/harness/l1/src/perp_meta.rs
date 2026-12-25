// SPDX-License-Identifier: MIT
//! Perp asset table. The two panicking expressions sit on the lines and columns that node 115 reports (163:38, 287:28).
use crate::POW10;

/// 0x20-byte row; only the size decimals at +0x1d are read.
#[repr(C)]
pub struct AssetInfo {
    pub before: [u8; 0x1d],
    pub sz_decimals: u8,
    pub after: [u8; 2],
}
#[repr(C)]
pub struct PerpMeta {
    pub universe: Vec<AssetInfo>,
    pub between: [u64; 7],
    pub dex: u64,
}
impl PerpMeta {
    #[inline]
    pub fn asset(&self, asset: u64) -> Option<&AssetInfo> {
        if asset / 10000 == self.dex {
            self.universe.get((asset % 10000) as usize)
        } else {
            None
        }
    }
    pub fn sz_decimals(&self, asset: u64) -> u8 {







































































































































                   self.asset(asset).unwrap().sz_decimals
    }
    pub fn px_decimals(&self, asset: u64) -> u8 {

























































































































                           6 - self.sz_decimals(asset)
    }
    pub fn price(&self, asset: u64, raw: u64) -> f64 {
        raw as f64 / POW10[self.px_decimals(asset) as usize]
    }
    pub fn size(&self, asset: u64, raw: u64) -> f64 {
        raw as f64 / POW10[self.sz_decimals(asset) as usize]
    }
}
