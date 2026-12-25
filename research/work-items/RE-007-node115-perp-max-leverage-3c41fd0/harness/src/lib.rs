//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x3c41fd0..0x3c42125` (341 B, GOT slot `0x64e6b78`, part of #3916 `risk`).
//!
//! Computes the first-tier max leverage (`u8`) for a perp asset ID `asset`:
//! - Indexes `self.universe` by `(asset % 10_000) as usize`.
//! - On out-of-bounds, returns tag `0x64` (`100`) with raw `asset: u64` at `+0x08`.
//! - Otherwise loads `margin_table_id: u32` at `PerpAssetInfo + 0x18`, resolves
//!   the borrowed margin table via `0x3c43150` (`GOT 0x64e6dc0`), and reads the
//!   first tier's `leverage` byte (`TierRow + 0x18`) from either the flat
//!   `VecDeque` or `BTreeMap` representation, defaulting to `3` when empty.
//! - Returns tag `0x1a2` (`418`) with the `u8` leverage at `+0x02`.
//!
//! Type, field, and variant names are descriptive placeholders grounded in
//! observed offsets and sibling packets (`RE-007-node115-margin-resolver`,
//! `RE-007-node115-first-tier`), not recovered private identifiers.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU8;

/// Margin-tier row (32 B; `deduction` at +16, `leverage` at +24).
#[repr(C)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierRow {
    pub prefix: [u64; 2],
    pub deduction: u64,
    pub leverage: NonZeroU8,
}

/// Two-representation ordered map: sorted `VecDeque` while small, `BTreeMap`
/// when large (tagged with `0x8000_0000_0000_0000` in word 0 via the deque
/// capacity niche).
#[derive(Debug, Clone)]
pub enum TierStorage {
    Flat(VecDeque<(u64, TierRow)>),
    Tree(BTreeMap<u64, TierRow>),
}

/// Borrowed margin-table view returned by `0x3c43150` (`Resolved.tiers` at +16).
#[repr(C)]
pub struct Resolved<'a> {
    pub name: &'a str,
    pub tiers: &'a TierStorage,
    pub metadata: u64,
}

/// Universe element (32 B stride; `margin_table_id: u32` at +24).
#[repr(C)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerpAssetInfo {
    pub prefix: [u64; 3],
    pub margin_table_id: u32,
    pub pad: u32,
}

/// Minimal `PerpMeta` prefix preserving `universe: Vec<PerpAssetInfo>` at +0.
#[repr(C)]
pub struct PerpMeta {
    pub universe: Vec<PerpAssetInfo>,
    pub rest: [u64; 3],
    pub fallback: TierStorage,
}

/// Flattened `u16`-tagged outcome matching the native `Result<u8, l1::Error>`
/// niche layout observed at `0x3c41fd0` and its 3 callers:
/// - `UnknownAsset(u64)` carries discriminant `0x64` (`100`) with payload at +8.
/// - `MaxLeverage(u8)` carries discriminant `0x1a2` (`418`) with payload at +2.
macro_rules! def_outcome {
    ($($v:ident),* ; $err:ident ; $($w:ident),*) => {
        #[allow(dead_code)]
        #[derive(Debug, PartialEq, Eq)]
        pub enum MaxLeverageOutcome {
            $($v,)*
            $err(u64),
            $($w,)*
            Big(u8, [u64; 3]),
            MaxLeverage(u8),
        }
    };
}

def_outcome!(
    V000, V001, V002, V003, V004, V005, V006, V007, V008, V009,
    V010, V011, V012, V013, V014, V015, V016, V017, V018, V019,
    V020, V021, V022, V023, V024, V025, V026, V027, V028, V029,
    V030, V031, V032, V033, V034, V035, V036, V037, V038, V039,
    V040, V041, V042, V043, V044, V045, V046, V047, V048, V049,
    V050, V051, V052, V053, V054, V055, V056, V057, V058, V059,
    V060, V061, V062, V063, V064, V065, V066, V067, V068, V069,
    V070, V071, V072, V073, V074, V075, V076, V077, V078, V079,
    V080, V081, V082, V083, V084, V085, V086, V087, V088, V089,
    V090, V091, V092, V093, V094, V095, V096, V097, V098, V099;
    UnknownAsset;
    W000, W001, W002, W003, W004, W005, W006, W007, W008, W009,
    W010, W011, W012, W013, W014, W015, W016, W017, W018, W019,
    W020, W021, W022, W023, W024, W025, W026, W027, W028, W029,
    W030, W031, W032, W033, W034, W035, W036, W037, W038, W039,
    W040, W041, W042, W043, W044, W045, W046, W047, W048, W049,
    W050, W051, W052, W053, W054, W055, W056, W057, W058, W059,
    W060, W061, W062, W063, W064, W065, W066, W067, W068, W069,
    W070, W071, W072, W073, W074, W075, W076, W077, W078, W079,
    W080, W081, W082, W083, W084, W085, W086, W087, W088, W089,
    W090, W091, W092, W093, W094, W095, W096, W097, W098, W099,
    W100, W101, W102, W103, W104, W105, W106, W107, W108, W109,
    W110, W111, W112, W113, W114, W115, W116, W117, W118, W119,
    W120, W121, W122, W123, W124, W125, W126, W127, W128, W129,
    W130, W131, W132, W133, W134, W135, W136, W137, W138, W139,
    W140, W141, W142, W143, W144, W145, W146, W147, W148, W149,
    W150, W151, W152, W153, W154, W155, W156, W157, W158, W159,
    W160, W161, W162, W163, W164, W165, W166, W167, W168, W169,
    W170, W171, W172, W173, W174, W175, W176, W177, W178, W179,
    W180, W181, W182, W183, W184, W185, W186, W187, W188, W189,
    W190, W191, W192, W193, W194, W195, W196, W197, W198, W199,
    W200, W201, W202, W203, W204, W205, W206, W207, W208, W209,
    W210, W211, W212, W213, W214, W215, W216, W217, W218, W219,
    W220, W221, W222, W223, W224, W225, W226, W227, W228, W229,
    W230, W231, W232, W233, W234, W235, W236, W237, W238, W239,
    W240, W241, W242, W243, W244, W245, W246, W247, W248, W249,
    W250, W251, W252, W253, W254, W255, W256, W257, W258, W259,
    W260, W261, W262, W263, W264, W265, W266, W267, W268, W269,
    W270, W271, W272, W273, W274, W275, W276, W277, W278, W279,
    W280, W281, W282, W283, W284, W285, W286, W287, W288, W289,
    W290, W291, W292, W293, W294, W295, W296, W297, W298, W299,
    W300, W301, W302, W303, W304, W305, W306, W307, W308, W309,
    W310, W311, W312, W313, W314, W315
);

impl PerpMeta {
    /// Out-of-line boundary matching GOT call `0x64e6dc0 -> 0x3c43150`.
    #[inline(never)]
    pub fn margin_table(&self, id: u32) -> Resolved<'_> {
        std::hint::black_box(Resolved {
            name: "",
            tiers: &self.fallback,
            metadata: id as u64,
        })
    }

    #[inline(always)]
    fn first_leverage(&self, id: u32) -> u8 {
        let table = self.margin_table(id);
        let first = match table.tiers {
            TierStorage::Flat(d) => d.front().map(|(_, r)| r),
            TierStorage::Tree(m) => m.first_key_value().map(|(_, r)| r),
        };
        first.map(|r| r.leverage.get()).unwrap_or(3)
    }

    /// Reconstructed node #115 `0x3c41fd0..0x3c42125` (341 B).
    #[inline(never)]
    pub fn max_leverage(&self, asset: u64) -> MaxLeverageOutcome {
        let Some(info) = self.universe.get((asset % 10_000) as usize) else {
            return MaxLeverageOutcome::UnknownAsset(asset);
        };
        MaxLeverageOutcome::MaxLeverage(self.first_leverage(info.margin_table_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn row(lev: u8) -> TierRow {
        TierRow {
            prefix: [0; 2],
            deduction: 0,
            leverage: NonZeroU8::new(lev).unwrap(),
        }
    }

    fn meta_with(universe_len: usize, fallback: TierStorage) -> PerpMeta {
        let universe = (0..universe_len)
            .map(|i| PerpAssetInfo {
                prefix: [0; 3],
                margin_table_id: i as u32,
                pad: 0,
            })
            .collect();
        PerpMeta {
            universe,
            rest: [0; 3],
            fallback,
        }
    }

    #[test]
    fn native_layouts_match_observed_offsets() {
        assert_eq!(size_of::<PerpAssetInfo>(), 32);
        assert_eq!(offset_of!(PerpAssetInfo, margin_table_id), 24);
        assert_eq!(size_of::<TierRow>(), 32);
        assert_eq!(offset_of!(TierRow, leverage), 24);
        assert_eq!(size_of::<(u64, TierRow)>(), 40);
        assert_eq!(offset_of!(Resolved<'_>, tiers), 16);
        assert_eq!(offset_of!(PerpMeta, universe), 0);
        assert_eq!(size_of::<MaxLeverageOutcome>(), 32);
    }

    #[test]
    fn asset_mod_10000_bounds_and_oob_payload() {
        let mut d = VecDeque::new();
        d.push_back((0, row(25)));
        let meta = meta_with(3, TierStorage::Flat(d));
        assert_eq!(meta.max_leverage(0), MaxLeverageOutcome::MaxLeverage(25));
        assert_eq!(meta.max_leverage(10_002), MaxLeverageOutcome::MaxLeverage(25));
        assert_eq!(meta.max_leverage(3), MaxLeverageOutcome::UnknownAsset(3));
        assert_eq!(meta.max_leverage(20_005), MaxLeverageOutcome::UnknownAsset(20_005));
    }

    #[test]
    fn wrapped_flat_deque_returns_logical_front_leverage() {
        let mut d = VecDeque::with_capacity(4);
        for (k, lev) in [(0, 50), (1, 40), (2, 20), (3, 10)] {
            d.push_back((k, row(lev)));
        }
        d.pop_front();
        d.pop_front();
        d.push_back((4, row(5)));
        d.push_back((5, row(4)));
        assert!(!d.as_slices().1.is_empty());
        let meta = meta_with(1, TierStorage::Flat(d));
        assert_eq!(meta.max_leverage(0), MaxLeverageOutcome::MaxLeverage(20));
    }

    #[test]
    fn multilevel_btree_returns_leftmost_leaf_leverage() {
        let mut m = BTreeMap::new();
        for k in (10u64..600).rev() {
            m.insert(k, row(12));
        }
        m.insert(0, row(40));
        let meta = meta_with(1, TierStorage::Tree(m));
        assert_eq!(meta.max_leverage(0), MaxLeverageOutcome::MaxLeverage(40));
    }

    #[test]
    fn empty_flat_and_tree_tables_default_to_three() {
        let m_flat = meta_with(1, TierStorage::Flat(VecDeque::new()));
        let m_tree = meta_with(1, TierStorage::Tree(BTreeMap::new()));
        assert_eq!(m_flat.max_leverage(0), MaxLeverageOutcome::MaxLeverage(3));
        assert_eq!(m_tree.max_leverage(0), MaxLeverageOutcome::MaxLeverage(3));
    }
}
