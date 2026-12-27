// SPDX-License-Identifier: MIT
//! Use the RE-007 owner types. Keep vector growth and display in an upstream crate.
mod types;
pub use types::*;
pub fn insert_price(v: &mut Vec<Price>, p: Price) {
    v.push(p)
}

// 0x46f3b70 invokes the default u32 display through 0x64e0270.
pub struct Wire(pub u32);
impl std::fmt::Display for Wire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[allow(dead_code)]
mod decimal_scaler;
pub fn scaled_price(words: [u32; 4], decimals: u8) -> Result<std::num::NonZeroU64, u16> {
    use decimal_scaler::{Decimal96, TAG_WRAPPER_REFUSED, scale_perp_w4};
    let [flags, hi, lo, mid] = words;
    let mag = ((hi as u128) << 64) | ((mid as u128) << 32) | lo as u128;
    let raw =
        Decimal96::new(flags >> 31 != 0, (flags >> 16) as u8, mag).ok_or(TAG_WRAPPER_REFUSED)?;
    let price = scale_perp_w4(raw, decimals).expect("size decimals exceed six")?;
    std::num::NonZeroU64::new(price).ok_or(TAG_WRAPPER_REFUSED)
}

use std::collections::BTreeSet;
#[allow(dead_code)]
mod pdi;
#[allow(dead_code)]
mod quantity_preparation {
    pub mod pdi_range;
}
// 0x3be28e5..0x3be28f5. The other 31 bytes of a market are not read here.
#[repr(C, align(8))]
pub struct Market {
    pub prefix: [u8; 0x1d],
    pub size_decimals: u8,
    pub suffix: [u8; 2],
}
#[repr(C)]
pub struct Context {
    pub markets: Vec<Market>,
    pub other: [u8; 0x50 - 24],
    pub dex: usize,
    pub other2: [u8; 0x4c8 - 0x58],
    pub suppressed: BTreeSet<usize>,
}

#[inline(never)]
pub fn validate(
    asset: usize,
    d: [u32; 4],
    c: &Context,
    w: &mut Vec<String>,
    k: OracleKind,
) -> Option<std::num::NonZeroU64> {
    let local = asset % 10_000;
    assert_eq!(asset / 10_000, c.dex);
    let decimals = c.markets[local].size_decimals;
    match scaled_price(d, decimals) {
        Ok(value) => Some(value),
        Err(_) => {
            let label = if k == OracleKind::ExternalPerp {
                "external perp"
            } else {
                "oracle"
            };
            let wire = pdi::PerpAsset(asset as u64).wire_id();
            w.push(format!(
                "Invalid {label} price asset={wire} error=Error converting float to price"
            ));
            None
        }
    }
}
