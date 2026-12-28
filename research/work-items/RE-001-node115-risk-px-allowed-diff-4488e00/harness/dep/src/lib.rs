//! Supporting clean-room types and external crate boundaries for node #115
//! `0x4488e00..0x44895ee` (`is_px_within_allowed_diff`, 2,030 B, NO-LSDA).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::{NonZeroU64, NonZeroU8};

/// Per-asset margin mode at `AssetInfo + 0x1c` (`0 = Normal`, `1 = NoCross`, `2 = StrictIsolated`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MarginMode {
    Normal = 0,
    NoCross = 1,
    StrictIsolated = 2,
}

/// Universe asset metadata row (32 B stride; `margin_table_id` at `+0x18`, `margin_mode` at `+0x1c`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetInfo {
    pub pad0: [u64; 3],
    pub margin_table_id: u32,
    pub margin_mode: MarginMode,
    pub pad1: [u8; 3],
}

/// Perpetual metadata prefix (`universe` at `+0x00`, `pdi` at `+0x50`).
#[repr(C)]
pub struct PerpMeta {
    pub universe: Vec<AssetInfo>,
    pub pad0: [u64; 7],
    pub pdi: usize,
    pub pad1: [u64; 4],
}

/// Oracle price row (96 B stride; `oracle_px` at `+0x00`, `mark_px` at `+0x20`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OracleEntry {
    pub oracle_px: u64,
    pub pad0: [u64; 3],
    pub mark_px: u64,
    pub pad1: [u64; 7],
}

/// Oracle state (`pxs: Vec<OracleEntry>` at `+0x00`).
#[repr(C)]
pub struct Oracle {
    pub pxs: Vec<OracleEntry>,
}

/// Timestamp (12 B) passed through to `Oracle::anchor_px`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time {
    pub secs: u64,
    pub nanos: u32,
}

/// Hybrid sorted map: `VecDeque<(K, V)>` while small, `BTreeMap<K, V>` when large
/// (niche discriminant `0x8000_0000_0000_0000` in word 0).
#[derive(Clone, Debug)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(d) => match d.binary_search_by(|(k, _)| k.cmp(key)) {
                Ok(idx) => d.get(idx).map(|(_, v)| v),
                Err(_) => None,
            },
            Self::Large(m) => m.get(key),
        }
    }

    #[inline(always)]
    pub fn first_key_value(&self) -> Option<(&K, &V)> {
        match self {
            Self::Small(d) => d.front().map(|(k, v)| (k, v)),
            Self::Large(m) => m.first_key_value(),
        }
    }
}

/// Margin tier row (32 B; `max_leverage: NonZeroU8` at `+0x18`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarginTier {
    pub pad0: [u64; 3],
    pub max_leverage: NonZeroU8,
    pub pad1: [u8; 7],
}

/// Borrowed margin table view returned by `PerpMeta::margin_table` (`tiers` at `+0x10`).
#[repr(C)]
pub struct MarginTableView<'a> {
    pub pad0: [u64; 2],
    pub tiers: &'a L1Map<u64, MarginTier>,
    pub pad1: u64,
}

/// Static empty table used by the default out-of-line stub in unit tests.
static EMPTY_TIERS: L1Map<u64, MarginTier> = L1Map::Small(VecDeque::new());

impl PerpMeta {
    /// Out-of-line boundary modeling `0x3c43150` (`GOT 0x64e6dc0`).
    #[inline(never)]
    pub fn margin_table(&self, table_id: u32) -> MarginTableView<'_> {
        black_box((self.pdi, table_id));
        MarginTableView {
            pad0: [0; 2],
            tiers: black_box(&EMPTY_TIERS),
            pad1: 0,
        }
    }
}

impl Oracle {
    /// Out-of-line boundary modeling `0x38bb170` (`GOT 0x64e78b0`).
    #[inline(never)]
    pub fn anchor_px(&self, asset: usize, cur_time: &Time, is_main: bool) -> Option<NonZeroU64> {
        let idx = black_box(asset % 10_000);
        if black_box(cur_time.secs == 0 && !is_main) {
            return None;
        }
        self.pxs
            .get(idx)
            .and_then(|e| NonZeroU64::new(if is_main { e.mark_px } else { e.oracle_px }))
    }
}
