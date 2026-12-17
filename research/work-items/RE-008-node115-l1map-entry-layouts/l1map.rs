//! Node #115 `base/src/l1_map` hybrid small-`VecDeque` / large-`BTreeMap` map
//! and `Entry` / `VacantEntry` / `OccupiedEntry` API.
//!
//! Binary-grounded against 79 relocation-qualified `base/src/l1_map/entry.rs` FDEs
//! (`19,901 B`) and `.rodata` panic strings `"Out of bounds access"` (`0x5ee15f`)
//! and `"occupied entry index"` (`0x5ee173`).

use std::collections::{btree_map, BTreeMap, VecDeque};

/// Compact rows switch to tree storage on a miss at this length.
pub const SMALL_CAPACITY_THRESHOLD: usize = 64;
/// Compact rows switch back to a sorted ring below this length.
const MIN_TREE_LEN: usize = 32;

/// Hybrid sorted map backed by `VecDeque<(K, V)>` when small and `BTreeMap<K, V>` when large.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

/// Entry view into an `L1Map<K, V>` mirroring node #115 `base/src/l1_map/entry.rs`.
pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

/// Vacant entry view into `L1Map<K, V>`.
pub enum VacantEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
        key: K,
    },
    Large(btree_map::VacantEntry<'a, K, V>),
}

/// Occupied entry view into `L1Map<K, V>`.
pub enum OccupiedEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
    },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[must_use]
    pub fn new() -> Self {
        Self::Small(VecDeque::new())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Small(deque) => deque.len(),
            Self::Large(map) => map.len(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn is_large(&self) -> bool {
        matches!(self, Self::Large(_))
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get_mut(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get_mut(key),
        }
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.entry(key) {
            Entry::Occupied(entry) => Some(std::mem::replace(entry.into_mut(), value)),
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
        }
    }

    /// Node #115 0x2dcd040. OccupiedEntry::remove_entry cannot switch representations.
    /// Direct removal rechecks tree size even when the tree had no such key.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let removed = match self {
            Self::Small(rows) => {
                let idx = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                rows.remove(idx).map(|(_, value)| value)
            }
            Self::Large(tree) => tree.remove(key),
        };
        self.demote_if_small(MIN_TREE_LEN);
        removed
    }

    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.demote_if_small(Self::ENTRY_LIMIT / 2);

        let position = if let Self::Small(rows) = self {
            let position = rows.binary_search_by(|(k, _)| k.cmp(&key));
            if position.is_err() && rows.len() >= Self::ENTRY_LIMIT {
                *self = Self::Large(std::mem::take(rows).into_iter().collect());
            }
            Some(position)
        } else {
            None
        };

        match self {
            Self::Small(rows) => match position.expect("compact map was searched") {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map: rows, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),
            },
            Self::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),
            },
        }
    }
}

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    pub fn get(&self) -> &V {
        match self {
            Self::Small { map, idx } => &map.get(*idx).expect("Out of bounds access").1,
            Self::Large(entry) => entry.get(),
        }
    }

    pub fn get_mut(&mut self) -> &mut V {
        match self {
            Self::Small { map, idx } => &mut map.get_mut(*idx).expect("Out of bounds access").1,
            Self::Large(entry) => entry.get_mut(),
        }
    }

    #[inline(always)]
    pub fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { map, idx } => &mut map.get_mut(idx).expect("Out of bounds access").1,
            Self::Large(entry) => entry.into_mut(),
        }
    }

    pub fn remove_entry(self) -> (K, V) {
        match self {
            Self::Small { map, idx } => map.remove(idx).expect("occupied entry index"),
            Self::Large(entry) => entry.remove_entry(),
        }
    }

    /// Replace the occupied value and return its previous value.
    pub fn insert(&mut self, value: V) -> V {
        std::mem::replace(self.get_mut(), value)
    }
}

impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    /// Insert the value and borrow it in place.
    #[inline(always)]
    pub fn insert(self, value: V) -> &'a mut V {
        self.insert_entry(value).into_mut()
    }

    #[inline(always)]
    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                OccupiedEntry::Small { map, idx }
            }
            Self::Large(entry) => OccupiedEntry::Large(entry.insert_entry(value)),
        }
    }
}

impl<'a, K: Ord, V> Entry<'a, K, V> {
    pub fn or_insert(self, default: V) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert_entry(default).into_mut(),
        }
    }

    pub fn or_default(self) -> &'a mut V
    where
        V: Default,
    {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert_entry(V::default()).into_mut(),
        }
    }

    /// Compute a value only when the key is absent.
    #[inline]
    pub fn or_insert_with<F: FnOnce() -> V>(self, make_value: F) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert(make_value()),
        }
    }
}

/// Borrow the sorted rows without converting storage. The two backing iterators
/// correspond to the branches in the #115 weight fold at 0x422e280.
pub enum Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Large(rows) => rows.next(),
        }
    }

    // The child-peer sequence writer at 0x504582c uses the remaining
    // lengths of both ring spans or the tree iterator's remaining count.
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
}

impl<'a, K, V> IntoIterator for &'a L1Map<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Iter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<K, V> L1Map<K, V> {
    // #115 0x4dc29d0 still uses 64/32 for a 248-byte row. At 272 bytes
    // (0x2db0e70 and 0x4dca560) a miss promotes even an empty ring and
    // a tree stays a tree. The wider observed layouts agree. Keep the
    // compact policy in the unresolved interval between those witnesses.
    const ENTRY_LIMIT: usize = if std::mem::size_of::<(K, V)>() >= 272 {
        0
    } else {
        SMALL_CAPACITY_THRESHOLD
    };

    #[inline]
    fn demote_if_small(&mut self, minimum: usize) {
        if let Self::Large(tree) = self
            && tree.len() < minimum
        {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    /// Build from unordered rows, rejecting duplicate keys after sorting.
    /// At 0x2da0580 a compact map retains at most 64 rows. For the wide
    /// case at 0x2dacaf0 only an empty input keeps the ring representation.
    #[must_use]
    pub fn from_unique_rows(mut rows: Vec<(K, V)>) -> Option<Self> {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if rows.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return None;
        }
        Some(Self::from_sorted_unique(rows))
    }

    #[inline]
    fn from_sorted_unique(rows: Vec<(K, V)>) -> Self {
        if rows.len() > Self::ENTRY_LIMIT {
            Self::Large(rows.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self::Small(ring)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lazy_insert_reads_the_input_only_on_a_miss() {
        for mut map in [
            L1Map::new(),
            L1Map::Large((0..32).map(|i| (i, [0; 3])).collect()),
        ] {
            let value = 42_u64;
            let key = 40;
            let row = map.entry(key).or_insert_with(|| [0, 0, value]);
            assert_eq!(*row, [0, 0, 42]);
            row[0] = 7;
            assert_eq!(
                *map.entry(key).or_insert_with(|| unreachable!()),
                [7, 0, 42]
            );
        }
    }

    #[test]
    fn small_and_large_entry_operations_match() {
        let mut map = L1Map::new();
        assert!(map.is_empty());
        assert!(!map.is_large());

        *map.entry(10u64).or_default() += 5;
        *map.entry(2u64).or_insert(7) += 3;
        *map.entry(10u64).or_default() += 1;
        assert_eq!(map.get(&10), Some(&6));
        assert_eq!(map.get(&2), Some(&10));

        if let Entry::Occupied(mut occ) = map.entry(2) {
            assert_eq!(*occ.get(), 10);
            *occ.get_mut() = 42;
            assert_eq!(occ.insert(13), 42);
            let (k, v) = occ.remove_entry();
            assert_eq!((k, v), (2, 13));
        } else {
            panic!("expected occupied entry for key 2");
        }
        assert_eq!(map.get(&2), None);

        // Promote across SMALL_CAPACITY_THRESHOLD to BTreeMap and verify Entry API again.
        for k in 0..(SMALL_CAPACITY_THRESHOLD as u64 + 8) {
            *map.entry(k).or_default() += k;
        }
        assert!(map.is_large());
        assert_eq!(map.get(&10), Some(&16));
        assert_eq!(map.get(&35), Some(&35));
        if let Entry::Occupied(mut occ) = map.entry(35) {
            assert_eq!(occ.insert(14), 35);
            assert_eq!(occ.remove_entry(), (35, 14));
        } else {
            panic!("expected occupied entry for key 35 in Large mode");
        }
        assert_eq!(map.get(&35), None);
    }
}

// ---- Appended by RE-008-node115-l1map-entry-layouts: three users per (K, V) layout in the same module (same
// ---- codegen unit), so rustc internalizes each L1Map::entry. Everything above is src/node115-base/src/l1_map.rs verbatim.

#[unsafe(no_mangle)]
pub fn k64_v64_a(m: &mut L1Map<u64, u64>, k: &u64, v: &u64) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn k64_v64_b(m: &mut L1Map<u64, u64>, k: &u64, v: &u64) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn k64_v64_c(m: &mut L1Map<u64, u64>, k: &u64, v: &u64) -> u64 {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

#[unsafe(no_mangle)]
pub fn ka20_v64_a(m: &mut L1Map<[u8; 20], u64>, k: &[u8; 20], v: &u64) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn ka20_v64_b(m: &mut L1Map<[u8; 20], u64>, k: &[u8; 20], v: &u64) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn ka20_v64_c(m: &mut L1Map<[u8; 20], u64>, k: &[u8; 20], v: &u64) -> u64 {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

#[unsafe(no_mangle)]
pub fn ks_va20_a(m: &mut L1Map<String, [u8; 20]>, k: &String, v: &[u8; 20]) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn ks_va20_b(m: &mut L1Map<String, [u8; 20]>, k: &String, v: &[u8; 20]) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn ks_va20_c(m: &mut L1Map<String, [u8; 20]>, k: &String, v: &[u8; 20]) -> [u8; 20] {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

#[unsafe(no_mangle)]
pub fn k64_vq3_a(m: &mut L1Map<u64, [u64; 3]>, k: &u64, v: &[u64; 3]) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn k64_vq3_b(m: &mut L1Map<u64, [u64; 3]>, k: &u64, v: &[u64; 3]) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn k64_vq3_c(m: &mut L1Map<u64, [u64; 3]>, k: &u64, v: &[u64; 3]) -> [u64; 3] {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

#[unsafe(no_mangle)]
pub fn k64_vq6_a(m: &mut L1Map<u64, [u64; 6]>, k: &u64, v: &[u64; 6]) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn k64_vq6_b(m: &mut L1Map<u64, [u64; 6]>, k: &u64, v: &[u64; 6]) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn k64_vq6_c(m: &mut L1Map<u64, [u64; 6]>, k: &u64, v: &[u64; 6]) -> [u64; 6] {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

#[unsafe(no_mangle)]
pub fn ka32_vs3_a(m: &mut L1Map<[u8; 32], (String, String, String)>, k: &[u8; 32], v: &(String, String, String)) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn ka32_vs3_b(m: &mut L1Map<[u8; 32], (String, String, String)>, k: &[u8; 32], v: &(String, String, String)) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn ka32_vs3_c(m: &mut L1Map<[u8; 32], (String, String, String)>, k: &[u8; 32], v: &(String, String, String)) -> (String, String, String) {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

/// 80-byte value stand-in for 0x3ccb770: a nested L1Map of plain 96-byte rows followed by 48 bytes of plain data.
#[derive(Clone)]
pub struct M80(pub L1Map<u64, [u64; 11]>, pub [u64; 6]);

#[unsafe(no_mangle)]
pub fn ka20_m80_a(m: &mut L1Map<[u8; 20], M80>, k: &[u8; 20], v: &M80) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn ka20_m80_b(m: &mut L1Map<[u8; 20], M80>, k: &[u8; 20], v: &M80) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn ka20_m80_c(m: &mut L1Map<[u8; 20], M80>, k: &[u8; 20], v: &M80) -> M80 {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

#[unsafe(no_mangle)]
pub fn k64_vs3q2_a(m: &mut L1Map<u64, (std::collections::BTreeSet<u64>, [u64; 8])>, k: &u64, v: &(std::collections::BTreeSet<u64>, [u64; 8])) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn k64_vs3q2_b(m: &mut L1Map<u64, (std::collections::BTreeSet<u64>, [u64; 8])>, k: &u64, v: &(std::collections::BTreeSet<u64>, [u64; 8])) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn k64_vs3q2_c(m: &mut L1Map<u64, (std::collections::BTreeSet<u64>, [u64; 8])>, k: &u64, v: &(std::collections::BTreeSet<u64>, [u64; 8])) -> (std::collections::BTreeSet<u64>, [u64; 8]) {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

/// Nested-map value stand-in for 0x2db1cb0 and five same-body FDEs: a 32-byte L1Map of plain 96-byte rows.
#[unsafe(no_mangle)]
pub fn ka20_vmap_a(m: &mut L1Map<[u8; 20], L1Map<[u8; 32], [u64; 8]>>, k: &[u8; 20], v: &L1Map<[u8; 32], [u64; 8]>) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn ka20_vmap_b(m: &mut L1Map<[u8; 20], L1Map<[u8; 32], [u64; 8]>>, k: &[u8; 20], v: &L1Map<[u8; 32], [u64; 8]>) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn ka20_vmap_c(m: &mut L1Map<[u8; 20], L1Map<[u8; 32], [u64; 8]>>, k: &[u8; 20], v: &L1Map<[u8; 32], [u64; 8]>) -> L1Map<[u8; 32], [u64; 8]> {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

/// Context user: the nested value map type is also used directly. Without these users ka20_vmap compiles
/// to a 1076-byte body (VecDeque drop out of line, tree drop inlined); with them it compiles to the 984-byte body.
#[unsafe(no_mangle)]
pub fn ka32_vq8_a(m: &mut L1Map<[u8; 32], [u64; 8]>, k: &[u8; 32], v: &[u64; 8]) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn ka32_vq8_b(m: &mut L1Map<[u8; 32], [u64; 8]>, k: &[u8; 32], v: &[u64; 8]) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn ka32_vq8_c(m: &mut L1Map<[u8; 32], [u64; 8]>, k: &[u8; 32], v: &[u64; 8]) -> [u64; 8] {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

/// 72-byte value stand-in for 0x3cc8af0: a nested L1Map of plain 32-byte rows, then 40 bytes of plain data.
/// The k64_vq3 layout above is its context user (the inner map type used directly with entry).
#[unsafe(no_mangle)]
pub fn ka32_vm72_a(m: &mut L1Map<[u8; 32], (L1Map<u64, [u64; 3]>, [u64; 5])>, k: &[u8; 32], v: &(L1Map<u64, [u64; 3]>, [u64; 5])) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn ka32_vm72_b(m: &mut L1Map<[u8; 32], (L1Map<u64, [u64; 3]>, [u64; 5])>, k: &[u8; 32], v: &(L1Map<u64, [u64; 3]>, [u64; 5])) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn ka32_vm72_c(m: &mut L1Map<[u8; 32], (L1Map<u64, [u64; 3]>, [u64; 5])>, k: &[u8; 32], v: &(L1Map<u64, [u64; 3]>, [u64; 5])) -> (L1Map<u64, [u64; 3]>, [u64; 5]) {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

/// A user in another module (another codegen unit) keeps this entry global (binding T). The global entry
/// returns its sret pointer in rax, as 0x3cc8af0 does; the internal entry (without this user) does not.
pub mod far_ka32_vm72 {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn ka32_vm72_m(m: &mut L1Map<[u8; 32], (L1Map<u64, [u64; 3]>, [u64; 5])>, k: &[u8; 32], v: &(L1Map<u64, [u64; 3]>, [u64; 5])) {
        *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
    }
}

/// 128-byte value stand-in for 0x2db1040, 0x2db9e30, 0x4dc42f0 and 0x4dc52b0: 80 plain bytes, a nested L1Map of
/// plain 24-byte rows at offset 0x50 (repr(C) keeps it there), then 16 plain bytes.
#[repr(C)]
#[derive(Clone)]
pub struct R128(pub [u64; 10], pub L1Map<u64, [u64; 2]>, pub [u64; 2]);

#[unsafe(no_mangle)]
pub fn knz_vr128_a(m: &mut L1Map<std::num::NonZeroI64, R128>, k: &std::num::NonZeroI64, v: &R128) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn knz_vr128_b(m: &mut L1Map<std::num::NonZeroI64, R128>, k: &std::num::NonZeroI64, v: &R128) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn knz_vr128_c(m: &mut L1Map<std::num::NonZeroI64, R128>, k: &std::num::NonZeroI64, v: &R128) -> R128 {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

/// User in another module: keeps this entry global (binding T), as for ka32_vm72.
pub mod far_knz_vr128 {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn knz_vr128_m(m: &mut L1Map<std::num::NonZeroI64, R128>, k: &std::num::NonZeroI64, v: &R128) {
        *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
    }
}

/// 160-byte value stand-in for 0x4dc31d0: a nested L1Map of plain 16-byte rows, then 128 plain bytes.
#[unsafe(no_mangle)]
pub fn k64_vm160_a(m: &mut L1Map<u64, (L1Map<u64, [u32; 2]>, [u64; 16])>, k: &u64, v: &(L1Map<u64, [u32; 2]>, [u64; 16])) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn k64_vm160_b(m: &mut L1Map<u64, (L1Map<u64, [u32; 2]>, [u64; 16])>, k: &u64, v: &(L1Map<u64, [u32; 2]>, [u64; 16])) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn k64_vm160_c(m: &mut L1Map<u64, (L1Map<u64, [u32; 2]>, [u64; 16])>, k: &u64, v: &(L1Map<u64, [u32; 2]>, [u64; 16])) -> (L1Map<u64, [u32; 2]>, [u64; 16]) {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

/// User in another module: keeps this entry global (binding T), as for ka32_vm72.
pub mod far_k64_vm160 {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn k64_vm160_m(m: &mut L1Map<u64, (L1Map<u64, [u32; 2]>, [u64; 16])>, k: &u64, v: &(L1Map<u64, [u32; 2]>, [u64; 16])) {
        *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
    }
}

/// 24-byte value stand-in for 0x4dc2420: a Vec of 16-byte plain elements, signed 32-bit key.
#[unsafe(no_mangle)]
pub fn ki32_vv16_a(m: &mut L1Map<i32, Vec<[u64; 2]>>, k: &i32, v: &Vec<[u64; 2]>) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn ki32_vv16_b(m: &mut L1Map<i32, Vec<[u64; 2]>>, k: &i32, v: &Vec<[u64; 2]>) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn ki32_vv16_c(m: &mut L1Map<i32, Vec<[u64; 2]>>, k: &i32, v: &Vec<[u64; 2]>) -> Vec<[u64; 2]> {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

/// User in another module: keeps this entry global (binding T), as for ka32_vm72.
pub mod far_ki32_vv16 {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn ki32_vv16_m(m: &mut L1Map<i32, Vec<[u64; 2]>>, k: &i32, v: &Vec<[u64; 2]>) {
        *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
    }
}

/// 128-byte value stand-in for 0x2db7800: 80 plain bytes, a String at offset 0x50 (repr(C) keeps it there), then
/// 24 plain bytes.
#[repr(C)]
#[derive(Clone)]
pub struct S128(pub [u64; 10], pub String, pub [u64; 3]);

#[unsafe(no_mangle)]
pub fn k64_vs128_a(m: &mut L1Map<u64, S128>, k: &u64, v: &S128) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn k64_vs128_b(m: &mut L1Map<u64, S128>, k: &u64, v: &S128) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn k64_vs128_c(m: &mut L1Map<u64, S128>, k: &u64, v: &S128) -> S128 {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

/// User in another module: keeps this entry global (binding T), as for ka32_vm72.
pub mod far_k64_vs128 {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn k64_vs128_m(m: &mut L1Map<u64, S128>, k: &u64, v: &S128) {
        *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
    }
}

#[unsafe(no_mangle)]
pub fn ka16_v64_a(m: &mut L1Map<[u8; 16], u64>, k: &[u8; 16], v: &u64) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn ka16_v64_b(m: &mut L1Map<[u8; 16], u64>, k: &[u8; 16], v: &u64) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn ka16_v64_c(m: &mut L1Map<[u8; 16], u64>, k: &[u8; 16], v: &u64) -> u64 {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

/// 104-byte value stand-in for 0x3cd5240: 16 plain bytes, a Vec of 24-byte plain elements at offset 0x10
/// (repr(C) keeps it there), then 64 plain bytes.
#[repr(C)]
#[derive(Clone)]
pub struct V104(pub [u64; 2], pub Vec<[u64; 3]>, pub [u64; 8]);

/// Users of V104 (0x3cd5240), 20-byte bytewise key.
#[unsafe(no_mangle)]
pub fn ka20_vv104_a(m: &mut L1Map<[u8; 20], V104>, k: &[u8; 20], v: &V104) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn ka20_vv104_b(m: &mut L1Map<[u8; 20], V104>, k: &[u8; 20], v: &V104) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn ka20_vv104_c(m: &mut L1Map<[u8; 20], V104>, k: &[u8; 20], v: &V104) -> V104 {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

/// User in another module: keeps this entry global (binding T), as for ka32_vm72.
pub mod far_ka20_vv104 {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn ka20_vv104_m(m: &mut L1Map<[u8; 20], V104>, k: &[u8; 20], v: &V104) {
        *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
    }
}

/// Global entry for 0x2db6ba0: 48-byte key ordered as a 32-byte memcmp then two unsigned u64s; 64-byte value whose first field is an L1Map of 96-byte plain rows (stand-in inner types), then 32 plain bytes.
#[unsafe(no_mangle)]
pub fn kt48_vm64_a(m: &mut L1Map<([u8; 32], u64, u64), (L1Map<u64, [u64; 11]>, [u64; 4])>, k: &([u8; 32], u64, u64), v: &(L1Map<u64, [u64; 11]>, [u64; 4])) {
    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn kt48_vm64_b(m: &mut L1Map<([u8; 32], u64, u64), (L1Map<u64, [u64; 11]>, [u64; 4])>, k: &([u8; 32], u64, u64), v: &(L1Map<u64, [u64; 11]>, [u64; 4])) -> usize {
    let _ = m.entry(k.clone()).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn kt48_vm64_c(m: &mut L1Map<([u8; 32], u64, u64), (L1Map<u64, [u64; 11]>, [u64; 4])>, k: &([u8; 32], u64, u64), v: &(L1Map<u64, [u64; 11]>, [u64; 4])) -> (L1Map<u64, [u64; 11]>, [u64; 4]) {
    m.entry(k.clone()).or_insert(v.clone()).clone()
}

/// User in another module: keeps this entry global (binding T), as for ka32_vm72.
pub mod far_kt48_vm64 {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn kt48_vm64_m(m: &mut L1Map<([u8; 32], u64, u64), (L1Map<u64, [u64; 11]>, [u64; 4])>, k: &([u8; 32], u64, u64), v: &(L1Map<u64, [u64; 11]>, [u64; 4])) {
        *m.entry(k.clone()).or_insert(v.clone()) = v.clone();
    }
}
