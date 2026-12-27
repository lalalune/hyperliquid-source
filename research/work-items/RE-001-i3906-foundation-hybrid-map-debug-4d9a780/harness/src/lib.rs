#![forbid(unsafe_code)]

//! Clean-room `rustc 1.95.0` reconstruction of node #115 FDE `0x4d9a780..0x4d9a8c5`
//! (`325 B`, `LSDA = None`): `<&HybridMap<K, V> as core::fmt::Debug>::fmt` for a
//! two-variant `VecDeque<(K, V)>` / `BTreeMap<K, V>` map with 104-byte (`0x68`)
//! entry stride. All type, field, and function names are descriptive placeholders.

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::fmt;

/// Placeholder 8-byte key type (8 + 96 = 104 = `0x68` entry stride).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EntryKey(pub u64);

impl fmt::Debug for EntryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("k")?;
        fmt::Debug::fmt(&self.0, f)
    }
}

/// Placeholder 96-byte value type (pair `(EntryKey, EntryValue)` has size `0x68`).
#[derive(Clone, Copy)]
pub struct EntryValue(pub [u64; 12]);

impl fmt::Debug for EntryValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.0.iter()).finish()
    }
}

/// Hybrid small-ring / B-tree map whose discriminant uses `VecDeque`'s high-bit
/// capacity niche (`0x8000_0000_0000_0000` -> `neg; jno`).
pub enum HybridMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// Inner iterator enum whose discriminant is `0`/`1` for `BTreeMap` (`LazyLeafRange`
/// niche) and `2` for `VecDeque`.
pub enum HybridMapIterInner<'a, K, V> {
    Large(btree_map::Iter<'a, K, V>),
    Small(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> Iterator for HybridMapIterInner<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            HybridMapIterInner::Large(it) => it.next(),
            HybridMapIterInner::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}

/// Thin newtype iterator matching the 72-byte (`0x48`) stack-passed `DebugMap::entries`
/// argument layout.
pub struct HybridMapIter<'a, K, V>(HybridMapIterInner<'a, K, V>);

impl<'a, K, V> Iterator for HybridMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

impl<K, V> HybridMap<K, V> {
    pub fn iter(&self) -> HybridMapIter<'_, K, V> {
        HybridMapIter(match self {
            HybridMap::Small(v) => HybridMapIterInner::Small(v.iter()),
            HybridMap::Large(m) => HybridMapIterInner::Large(m.iter()),
        })
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for HybridMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

/// Target function matching node #115 FDE `0x4d9a780..0x4d9a8c5` (`325 B`):
/// `<&HybridMap<EntryKey, EntryValue> as fmt::Debug>::fmt`.
#[inline(never)]
pub fn fmt_hybrid_map_ref(
    self_ref: &&HybridMap<EntryKey, EntryValue>,
    f: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    let map: &HybridMap<EntryKey, EntryValue> = *self_ref;
    fmt::Debug::fmt(map, f)
}
