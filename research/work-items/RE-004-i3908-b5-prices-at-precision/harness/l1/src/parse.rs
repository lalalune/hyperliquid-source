#![forbid(unsafe_code)]
//! Non-zero prices scaled to a market's precision.

use std::hint::black_box;
use std::num::NonZeroU64;

use crate::err::L1Err;
use crate::meta::{PerpMeta, SpotMeta};

/// Source value of a price; only its address is passed on.
pub type RawPx = u64;

/// Exported (GOT-called) boundary behind slot `0x64e6468` (body not modelled).
#[inline(never)]
pub fn scaled(raw: &RawPx, kind: u32, decimals: u8) -> Result<u64, L1Err> {
    black_box((raw as *const _ as usize, kind, decimals));
    black_box(Ok(0))
}

/// Targets `0x2891af0` and `0x5a00b00` (436 B each).
#[inline(never)]
pub(crate) fn spot_px_2891af0(meta: &SpotMeta, spot: usize, raw: &RawPx) -> Result<NonZeroU64, L1Err> {
    let px = scaled(raw, 2, meta.px_decimals(spot)).map_err(|_| L1Err::BadPxText)?;
    if px == 0 {
        return Err(L1Err::BadPxText);
    }
    NonZeroU64::new(px).ok_or(L1Err::BadPxText)
}

/// Targets `0x3be28a0` and `0x5a00cc0` (423 B each).
#[inline(never)]
pub(crate) fn perp_px_3be28a0(meta: &PerpMeta, asset: usize, raw: &RawPx) -> Result<NonZeroU64, L1Err> {
    let px = scaled(raw, 2, meta.px_decimals(asset)).map_err(|_| L1Err::BadPxText)?;
    if px == 0 {
        return Err(L1Err::BadPxText);
    }
    NonZeroU64::new(px).ok_or(L1Err::BadPxText)
}

#[inline(never)]
pub fn anchor() {
    black_box(scaled as fn(&RawPx, u32, u8) -> Result<u64, L1Err>);
    black_box(spot_px_2891af0 as fn(&SpotMeta, usize, &RawPx) -> Result<NonZeroU64, L1Err>);
    black_box(perp_px_3be28a0 as fn(&PerpMeta, usize, &RawPx) -> Result<NonZeroU64, L1Err>);
}
