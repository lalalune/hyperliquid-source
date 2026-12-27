//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x4488e00..0x44895ee` (2,030 B, FDE `#81398` / `0xebcf8c`, CIE `0xca6ed8`, `NO-LSDA`).
//!
//! Checks whether an order price `px` lies within the allowed relative deviation
//! from the asset's reference price (anchor / mark / oracle), applying per-asset
//! override caps (`+0x318`, `+0x338`, `+0x358`), HIP-3 / non-normal dual mark+oracle
//! checks, and margin-table first-tier leverage caps (`0.2` when `max_leverage < 6`,
//! else `1.0 / f64::from(max_leverage)`).

#![forbid(unsafe_code)]

use dep::{AssetInfo, L1Map, MarginMode, Oracle, PerpMeta, Time};
use std::num::NonZeroU64;

/// Order side (`0` = Bid, `1` = Ask).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Bid,
    Ask,
}

/// Distinguishes main-dex (`Main`, tag `!= 0x8000_0000_0000_0000`) from HIP-3 (`Hip3`).
pub enum MainOrHip3 {
    Main(Vec<u8>),
    Hip3,
}

impl MainOrHip3 {
    #[inline]
    pub fn is_main(&self) -> bool {
        matches!(self, Self::Main(_))
    }
}

/// Clearinghouse layout prefix matching observed node #115 offsets:
/// - `+0x000`: `meta: PerpMeta`
/// - `+0x148`: `oracle: Oracle`
/// - `+0x318`: `map_318: L1Map<usize, f64>` (primary per-asset max px diff override)
/// - `+0x338`: `map_338: L1Map<usize, f64>` (HIP-3 non-normal mark/anchor cap, default `0.5`)
/// - `+0x358`: `map_358: L1Map<usize, f64>` (HIP-3 non-normal oracle cap, default `2.0`)
/// - `+0x378`: `main_or_hip3: MainOrHip3`
#[repr(C)]
pub struct Clearinghouse {
    pub meta: PerpMeta,
    pub pad_a: [u64; 26],
    pub oracle: Oracle,
    pub pad_b: [u64; 55],
    pub map_318: L1Map<usize, f64>,
    pub map_338: L1Map<usize, f64>,
    pub map_358: L1Map<usize, f64>,
    pub main_or_hip3: MainOrHip3,
}

pub mod perp_meta {
    use super::*;

    pub fn asset_info(meta: &PerpMeta, asset: usize) -> &AssetInfo {
        let info = if asset / 10000 == meta.pdi {
            meta.universe.get(asset % 10000)
        } else {
            None
        };
        info.unwrap()
    }

    pub fn first_leverage(meta: &PerpMeta, table_id: u32) -> u8 {
        let table = meta.margin_table(table_id);
        table
            .tiers
            .first_key_value()
            .map(|(_, t)| t.max_leverage.get())
            .unwrap_or(3)
    }

    pub fn max_leverage(meta: &PerpMeta, asset: usize) -> u8 {
        let table_id = asset_info(meta, asset).margin_table_id;
        first_leverage(meta, table_id)
    }
}

pub mod oracle_mod {
    use super::*;

    pub fn mark_px(oracle: &Oracle, asset: usize) -> u64 {
        oracle.pxs[asset % 10000].mark_px
    }

    pub fn oracle_px(oracle: &Oracle, asset: usize) -> u64 {
        oracle.pxs[asset % 10000].oracle_px
    }
}

#[inline]
fn check_px_diff(px: u64, ref_px: u64, side: Side, max_diff: f64) -> bool {
    let rel = (px as f64) / (ref_px as f64) - 1.0;
    let sign = match side {
        Side::Bid => 1.0,
        Side::Ask => -1.0,
    };
    rel * sign <= max_diff
}

#[inline]
fn max_px_diff(ch: &Clearinghouse, asset: usize, is_main: bool) -> f64 {
    if !is_main && perp_meta::asset_info(&ch.meta, asset).margin_mode != MarginMode::Normal {
        ch.map_338.get(&asset).copied().unwrap_or(0.5)
    } else if let Some(&v) = ch.map_318.get(&asset) {
        v
    } else {
        let lev = perp_meta::max_leverage(&ch.meta, asset);
        if lev < 6 {
            0.2
        } else {
            1.0 / f64::from(lev)
        }
    }
}

/// Reconstructed target `0x4488e00..0x44895ee` (2,030 B, NO-LSDA).
pub fn is_px_within_allowed_diff(
    ch: &Clearinghouse,
    _unused: bool,
    asset: usize,
    side: Side,
    px: u64,
    cur_time: &Time,
) -> bool {
    let is_main = ch.main_or_hip3.is_main();
    let anchor: Option<NonZeroU64> = ch.oracle.anchor_px(asset, cur_time, is_main);
    let max_diff = max_px_diff(ch, asset, is_main);
    if !is_main && perp_meta::asset_info(&ch.meta, asset).margin_mode != MarginMode::Normal {
        let ref_px = match anchor {
            Some(a) => a.get(),
            None => oracle_mod::mark_px(&ch.oracle, asset),
        };
        if !check_px_diff(px, ref_px, side, max_diff) {
            return false;
        }
        let max_oracle_diff = ch.map_358.get(&asset).copied().unwrap_or(2.0);
        if !check_px_diff(
            px,
            oracle_mod::oracle_px(&ch.oracle, asset),
            side,
            max_oracle_diff,
        ) {
            return false;
        }
    } else {
        let ref_px = anchor.map_or_else(
            || {
                if is_main {
                    oracle_mod::mark_px(&ch.oracle, asset)
                } else {
                    oracle_mod::oracle_px(&ch.oracle, asset)
                }
            },
            NonZeroU64::get,
        );
        if !check_px_diff(px, ref_px, side, max_diff) {
            return false;
        }
    }
    true
}

/// Helper keeping `VecDeque<(usize, f64)>::binary_search_by` monomorphized cleanly.
pub fn helper_lookup(m: &L1Map<usize, f64>, k: &usize) -> Option<f64> {
    m.get(k).copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use dep::{MarginTier, OracleEntry};
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{offset_of, size_of};

    fn sample_ch(mode: MarginMode, is_main: bool) -> Clearinghouse {
        Clearinghouse {
            meta: PerpMeta {
                universe: vec![AssetInfo {
                    pad0: [0; 3],
                    margin_table_id: 1,
                    margin_mode: mode,
                    pad1: [0; 3],
                }],
                pad0: [0; 7],
                pdi: 0,
                pad1: [0; 4],
            },
            pad_a: [0; 26],
            oracle: Oracle {
                pxs: vec![OracleEntry {
                    oracle_px: 1_000,
                    pad0: [0; 3],
                    mark_px: 1_000,
                    pad1: [0; 7],
                }],
            },
            pad_b: [0; 55],
            map_318: L1Map::Small(VecDeque::new()),
            map_338: L1Map::Small(VecDeque::new()),
            map_358: L1Map::Small(VecDeque::new()),
            main_or_hip3: if is_main {
                MainOrHip3::Main(Vec::new())
            } else {
                MainOrHip3::Hip3
            },
        }
    }

    #[test]
    fn native_offsets_and_sizes() {
        assert_eq!(size_of::<AssetInfo>(), 32);
        assert_eq!(offset_of!(AssetInfo, margin_table_id), 0x18);
        assert_eq!(offset_of!(AssetInfo, margin_mode), 0x1c);
        assert_eq!(offset_of!(PerpMeta, pdi), 0x50);
        assert_eq!(size_of::<OracleEntry>(), 96);
        assert_eq!(offset_of!(OracleEntry, oracle_px), 0x00);
        assert_eq!(offset_of!(OracleEntry, mark_px), 0x20);
        assert_eq!(size_of::<MarginTier>(), 32);
        assert_eq!(offset_of!(MarginTier, max_leverage), 0x18);
        assert_eq!(offset_of!(Clearinghouse, meta), 0x000);
        assert_eq!(offset_of!(Clearinghouse, oracle), 0x148);
        assert_eq!(offset_of!(Clearinghouse, map_318), 0x318);
        assert_eq!(offset_of!(Clearinghouse, map_338), 0x338);
        assert_eq!(offset_of!(Clearinghouse, map_358), 0x358);
        assert_eq!(offset_of!(Clearinghouse, main_or_hip3), 0x378);
    }

    #[test]
    fn main_mode_default_and_override_caps() {
        let mut ch = sample_ch(MarginMode::Normal, true);
        let t = Time { secs: 1, nanos: 0 };
        // Default fallback when margin table empty -> lev=3 < 6 -> 0.2 (20%)
        assert!(is_px_within_allowed_diff(&ch, false, 0, Side::Bid, 1_200, &t));
        assert!(!is_px_within_allowed_diff(&ch, false, 0, Side::Bid, 1_201, &t));
        assert!(is_px_within_allowed_diff(&ch, false, 0, Side::Ask, 800, &t));
        assert!(!is_px_within_allowed_diff(&ch, false, 0, Side::Ask, 799, &t));

        // Override map_318 (Large BTreeMap) to 12.5% (exact dyadic fraction)
        let mut m = BTreeMap::new();
        m.insert(0usize, 0.125);
        ch.map_318 = L1Map::Large(m);
        assert!(is_px_within_allowed_diff(&ch, false, 0, Side::Bid, 1_125, &t));
        assert!(!is_px_within_allowed_diff(&ch, false, 0, Side::Bid, 1_126, &t));
    }

    #[test]
    fn hip3_non_normal_dual_mark_and_oracle_checks() {
        let mut ch = sample_ch(MarginMode::StrictIsolated, false);
        ch.oracle.pxs[0].mark_px = 2_000;
        ch.oracle.pxs[0].oracle_px = 1_000;
        let t_no_anchor = Time { secs: 0, nanos: 0 };
        // Default map_338 = 0.5 around mark_px (2000 -> up to 3000),
        // default map_358 = 2.0 around oracle_px (1000 -> up to 3000).
        assert!(is_px_within_allowed_diff(
            &ch,
            false,
            0,
            Side::Bid,
            3_000,
            &t_no_anchor
        ));
        assert!(!is_px_within_allowed_diff(
            &ch,
            false,
            0,
            Side::Bid,
            3_001,
            &t_no_anchor
        ));

        // Tighten map_358 (Small VecDeque) to 1.5 around oracle_px (1000 -> max 2500)
        let mut d = VecDeque::new();
        d.push_back((0usize, 1.5));
        ch.map_358 = L1Map::Small(d);
        assert!(is_px_within_allowed_diff(
            &ch,
            false,
            0,
            Side::Bid,
            2_500,
            &t_no_anchor
        ));
        assert!(!is_px_within_allowed_diff(
            &ch,
            false,
            0,
            Side::Bid,
            2_501,
            &t_no_anchor
        ));
    }

    #[test]
    fn helper_lookup_works_for_small_and_large() {
        let mut d = VecDeque::new();
        d.push_back((7usize, 0.25));
        assert_eq!(helper_lookup(&L1Map::Small(d), &7), Some(0.25));
        let mut b = BTreeMap::new();
        b.insert(9usize, 0.125);
        assert_eq!(helper_lookup(&L1Map::Large(b), &9), Some(0.125));
    }
}
