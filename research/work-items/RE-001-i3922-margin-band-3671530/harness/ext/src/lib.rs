//! Clean-room external boundary for the margin-band reconstruction (node #115
//! FDE 0x3671530..0x3671719, 489 B).
//!
//! Models the asset metadata layout and the cross-crate, non-`dso_local`
//! (`GOTPCREL`) margin-table resolver (`0x64e6dc0 -> 0x3c43150`).
//!
//! All crate, type, and function names are descriptive placeholders.

#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};

/// 32-byte map: an ordered tree, or a ring buffer of `(key, value)` pairs. The
/// tree variant is encoded in the capacity niche of the ring.
pub enum KeyedMap<K, V> {
    Tree(BTreeMap<K, V>),
    Ring(VecDeque<(K, V)>),
}

impl<K: Ord, V> KeyedMap<K, V> {
    #[inline]
    pub fn first(&self) -> Option<(&K, &V)> {
        match self {
            KeyedMap::Tree(tree) => tree.first_key_value(),
            KeyedMap::Ring(ring) => ring.front().map(|(key, value)| (key, value)),
        }
    }
}

/// 32-byte tier with the leverage limit at `+0x18`.
#[derive(Clone, Copy)]
pub struct MarginTier {
    pub words: [u64; 3],
    pub max_leverage: u8,
}

pub type Tiers = KeyedMap<u64, MarginTier>;

/// 32-byte asset row with the margin table id at `+0x18`.
#[repr(C)]
pub struct AssetRow {
    pub words: [u64; 3],
    pub margin_table: u32,
}

#[repr(C)]
pub struct AssetMeta {
    pub rows: Vec<AssetRow>,
    pub tables: Vec<Tiers>,
}

/// 32-byte resolver result with the tier map reference at `+0x10`.
#[repr(C)]
pub struct MarginView<'a> {
    pub label: Option<u64>,
    pub tiers: &'a Tiers,
    pub tail: u64,
}

impl AssetMeta {
    /// Boundary stand-in for the registered resolver callee (`0x3c43150`).
    #[inline(never)]
    pub fn margin_view(&self, table: u32) -> MarginView<'_> {
        MarginView { label: None, tiers: &self.tables[table as usize], tail: 0 }
    }
}
