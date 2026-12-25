// SPDX-License-Identifier: MIT
use crate::{fixed::decimal_from_f64, spot_meta::SpotMeta};
use errm::{to_units, Round};
use std::num::NonZeroU64;

/// 0x369f730: a price in USDC (`px * factor`) in raw units of the first USDC pair of a token.
pub fn usdc_px(token: u64, meta: &SpotMeta, px: f64, factor: f64) -> Option<NonZeroU64> {
    let px = decimal_from_f64(px * factor).ok()?;
    let pair = meta.usdc_pair(token)?;
    NonZeroU64::new(to_units(px, Round::HalfEven, meta.px_decimals(pair)).ok()?)
}
