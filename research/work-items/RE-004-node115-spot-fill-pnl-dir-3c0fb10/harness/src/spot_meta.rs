// SPDX-License-Identifier: MIT
//! Spot pair indexing (`l1/src/spot_meta.rs:590:25`) and quote-token USDC price lookup.
#![forbid(unsafe_code)]

use crate::map_wrap;
use ext::{SpotInfo, SpotMeta};

#[inline]
pub fn spot(spot: usize, meta: &SpotMeta) -> &SpotInfo {
    &meta.spot_infos[spot]
}

pub fn quote_px(meta: &SpotMeta, quote: usize) -> u64 {
    map_wrap::get(&meta.quote_scales, &quote)
        .copied()
        .unwrap_or_else(|| meta.usdc_wei_per_base_sz(quote))
}
