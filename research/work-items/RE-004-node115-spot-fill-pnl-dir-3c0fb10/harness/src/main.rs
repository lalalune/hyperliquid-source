// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node #115 `0x3c0fb10..0x3c0fe7c` (876 B, NO-LSDA):
//! Spot fill closed-PnL (USDC `f64`) and display direction (`"Buy"` / `"Sell"`).
#![forbid(unsafe_code)]

mod leg;
mod map_wrap;
mod qtys;
mod spot_meta;

use ext::SpotMeta;
use qtys::SignedNtl;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::num::NonZeroU64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    Bid = 0,
    Ask = 1,
}

#[repr(C)]
pub struct FillArgs<'a> {
    pub entry_ntl: Option<u64>,     // +0x00..+0x10
    pub meta: &'a SpotMeta,         // +0x10
    pub spot: usize,                // +0x18
    pub px: Option<NonZeroU64>,     // +0x20
    pub sz: u64,                    // +0x28
    pub total_wei: u64,             // +0x30
    pub pad38: [u64; 3],            // +0x38..+0x50
    pub pad50: u32,                 // +0x50
    pub side: Side,                 // +0x54
}

#[inline]
fn compute_closed_pnl(args: FillArgs<'_>) -> f64 {
    let spot_idx = args.spot;
    let entry_ntl = match (args.entry_ntl, args.side) {
        (Some(v), Side::Ask) => v,
        _ => return 0.0,
    };
    let meta = args.meta;
    let px = args.px;
    let sz = args.sz;
    let total_wei = args.total_wei;
    let info = spot_meta::spot(spot_idx, meta);
    let quote = info.tokens[1];
    if entry_ntl == 0 {
        return 0.0;
    }
    let sz_wei = meta.checked_sz_to_wei(info.tokens[0], sz);
    let Some(frac) = qtys::wei_fraction(sz_wei, total_wei) else {
        return 0.0;
    };
    if entry_ntl >= u64::MAX / 100 {
        return 0.0;
    }
    let sell_ntl: u64 = match px {
        Some(px) => {
            let Some(scaled) = meta.quote_token_scale(px, spot_idx) else {
                return 0.0;
            };
            let Some(prod) = scaled.get().checked_mul(sz) else {
                return 0.0;
            };
            if prod >= i64::MAX as u64 {
                return 0.0;
            }
            prod
        }
        None => 0,
    };
    let cost_ntl = SignedNtl::scale(entry_ntl, frac);
    let pnl_quote = SignedNtl(sell_ntl as i64) - cost_ntl;
    if quote == 0 {
        pnl_quote.to_f()
    } else {
        let quote_px = spot_meta::quote_px(meta, quote);
        let Some(abs_usdc) =
            leg::leg_rounded(pnl_quote.0.unsigned_abs(), quote, quote_px, false, meta)
        else {
            return 0.0;
        };
        let signed = SignedNtl::from_unsigned(abs_usdc);
        if pnl_quote.0 < 0 {
            SignedNtl(-signed.0).to_f()
        } else {
            signed.to_f()
        }
    }
}

/// Target `0x3c0fb10..0x3c0fe7c` (876 B, NO-LSDA).
/// Called through GOT `0x64e9618` from `0x545ef0f` inside `0x545eaf0..0x545fa29`.
#[inline(never)]
pub fn spot_fill_pnl_dir_3c0fb10(args: FillArgs<'_>) -> (f64, &'static str) {
    let side = args.side;
    let pnl = compute_closed_pnl(args);
    let dir = match side {
        Side::Bid => "Buy",
        Side::Ask => "Sell",
    };
    (pnl, dir)
}

fn main() {
    black_box(spot_fill_pnl_dir_3c0fb10 as fn(FillArgs<'_>) -> (f64, &'static str));
    black_box(leg::leg_rounded as fn(u64, usize, u64, bool, &SpotMeta) -> Option<u64>);
    black_box(
        map_wrap::btree_get as for<'a, 'b> fn(&'a BTreeMap<usize, u64>, &'b usize) -> Option<&'a u64>,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ext::{Map, SpotInfo};
    use std::collections::VecDeque;

    fn make_meta(tokens: [usize; 2], scales: Map<usize, u64>) -> SpotMeta {
        SpotMeta {
            spot_infos: vec![SpotInfo {
                tokens,
                rest: [0; 2],
            }],
            pad18: [0; 0x288 - 0x18],
            quote_scales: scales,
        }
    }

    fn base_args(meta: &SpotMeta) -> FillArgs<'_> {
        FillArgs {
            entry_ntl: Some(200_000_000),
            meta,
            spot: 0,
            px: NonZeroU64::new(30_000_000),
            sz: 10,
            total_wei: 20,
            pad38: [0; 3],
            pad50: 0,
            side: Side::Ask,
        }
    }

    #[test]
    fn buy_or_missing_entry_returns_zero_with_side_label() {
        let meta = make_meta([1, 0], Map::Small(VecDeque::new()));
        let mut buy = base_args(&meta);
        buy.side = Side::Bid;
        assert_eq!(spot_fill_pnl_dir_3c0fb10(buy), (0.0, "Buy"));

        let mut none_entry = base_args(&meta);
        none_entry.entry_ntl = None;
        assert_eq!(spot_fill_pnl_dir_3c0fb10(none_entry), (0.0, "Sell"));

        let mut zero_entry = base_args(&meta);
        zero_entry.entry_ntl = Some(0);
        assert_eq!(spot_fill_pnl_dir_3c0fb10(zero_entry), (0.0, "Sell"));
    }

    #[test]
    fn usdc_quote_positive_negative_and_zero_pnl() {
        let meta = make_meta([1, 0], Map::Small(VecDeque::new()));
        // sell_ntl = 300_000_000, cost_ntl = 200_000_000 * (10 / 20) = 100_000_000 => +2.0 USDC
        assert_eq!(spot_fill_pnl_dir_3c0fb10(base_args(&meta)), (2.0, "Sell"));

        // px = None => sell_ntl = 0, cost_ntl = 100_000_000 => -1.0 USDC
        let mut no_px = base_args(&meta);
        no_px.px = None;
        assert_eq!(spot_fill_pnl_dir_3c0fb10(no_px), (-1.0, "Sell"));

        // sell_ntl == cost_ntl => exact 0.0
        let mut flat = base_args(&meta);
        flat.px = NonZeroU64::new(10_000_000);
        assert_eq!(spot_fill_pnl_dir_3c0fb10(flat), (0.0, "Sell"));
    }

    #[test]
    fn guard_rails_return_zero() {
        let meta = make_meta([1, 0], Map::Small(VecDeque::new()));
        // total_wei == 0
        let mut z_tot = base_args(&meta);
        z_tot.total_wei = 0;
        assert_eq!(spot_fill_pnl_dir_3c0fb10(z_tot), (0.0, "Sell"));

        // checked_sz_to_wei == None
        let mut bad_sz = base_args(&meta);
        bad_sz.sz = u64::MAX;
        assert_eq!(spot_fill_pnl_dir_3c0fb10(bad_sz), (0.0, "Sell"));

        // entry_ntl >= u64::MAX / 100
        let mut huge_entry = base_args(&meta);
        huge_entry.entry_ntl = Some(u64::MAX / 100);
        assert_eq!(spot_fill_pnl_dir_3c0fb10(huge_entry), (0.0, "Sell"));

        // quote_token_scale == None
        let mut bad_px = base_args(&meta);
        bad_px.px = NonZeroU64::new(u64::MAX);
        assert_eq!(spot_fill_pnl_dir_3c0fb10(bad_px), (0.0, "Sell"));

        // prod >= i64::MAX
        let mut huge_prod = base_args(&meta);
        huge_prod.px = NonZeroU64::new(i64::MAX as u64);
        huge_prod.sz = 1;
        assert_eq!(spot_fill_pnl_dir_3c0fb10(huge_prod), (0.0, "Sell"));
    }

    #[test]
    fn non_usdc_quote_small_large_and_fallback_paths() {
        // Small VecDeque hit: quote=7 -> px=2 => +200_000_000 * 2 / 1e8 = 4.0
        let mut q = VecDeque::new();
        q.push_back((7usize, 2u64));
        let meta_small = make_meta([1, 7], Map::Small(q));
        assert_eq!(spot_fill_pnl_dir_3c0fb10(base_args(&meta_small)), (4.0, "Sell"));

        // Large BTreeMap hit with negative PnL: -100_000_000 * 3 / 1e8 = -3.0
        let mut bt = BTreeMap::new();
        bt.insert(7usize, 3u64);
        let meta_large = make_meta([1, 7], Map::Large(bt));
        let mut neg = base_args(&meta_large);
        neg.px = None;
        assert_eq!(spot_fill_pnl_dir_3c0fb10(neg), (-3.0, "Sell"));

        // Miss -> fallback usdc_wei_per_base_sz (1) => +2.0
        let meta_miss = make_meta([1, 7], Map::Small(VecDeque::new()));
        assert_eq!(spot_fill_pnl_dir_3c0fb10(base_args(&meta_miss)), (2.0, "Sell"));

        // leg_rounded None (px == 0 in map) => 0.0
        let mut q_zero = VecDeque::new();
        q_zero.push_back((7usize, 0u64));
        let meta_zero = make_meta([1, 7], Map::Small(q_zero));
        assert_eq!(spot_fill_pnl_dir_3c0fb10(base_args(&meta_zero)), (0.0, "Sell"));
    }

    #[test]
    #[should_panic]
    fn out_of_bounds_spot_panics() {
        let meta = make_meta([1, 0], Map::Small(VecDeque::new()));
        let mut oob = base_args(&meta);
        oob.spot = 9;
        let _ = spot_fill_pnl_dir_3c0fb10(oob);
    }
}
