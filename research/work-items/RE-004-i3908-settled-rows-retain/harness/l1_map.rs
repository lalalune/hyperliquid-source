//! Boundaries for the node's hybrid map: finding an entry and inserting a default value.
//! The types follow `src/node115-base/src/l1_map.rs`; the bodies are stand-ins without its change of storage.
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    #[cfg_attr(not(test), allow(dead_code))]
    Large(BTreeMap<K, V>),
}

pub enum VacantEntry<'a, K, V> {
    Small { map: &'a mut VecDeque<(K, V)>, idx: usize, key: K },
    Large(btree_map::VacantEntry<'a, K, V>),
}

pub enum OccupiedEntry<'a, K, V> {
    Small { map: &'a mut VecDeque<(K, V)>, idx: usize },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    /// Boundary for `0x2db1410` and `0x4dc2d80`.
    #[inline(never)]
    pub fn entry(&mut self, mut key: K) -> Entry<'_, K, V> {
        // The caller must keep its own copy of the key, as in the node.
        black_box(&mut key);
        // The real function can panic, so the caller needs its cleanup path.
        assert!(!black_box(false));
        match self {
            Self::Small(map) => match map.binary_search_by(|row| row.0.cmp(&key)) {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small { map, idx, key }),
            },
            Self::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),
            },
        }
    }
}

impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
    /// Boundary for `0x24239e0` and `0x4da3f20`.
    #[inline(never)]
    pub fn or_default(self) -> &'a mut V {
        match self {
            Self::Vacant(VacantEntry::Small { map, idx, key }) => {
                map.insert(idx, (key, V::default()));
                &mut map[idx].1
            }
            Self::Vacant(VacantEntry::Large(entry)) => entry.insert(V::default()),
            Self::Occupied(OccupiedEntry::Small { map, idx }) => &mut map[idx].1,
            Self::Occupied(OccupiedEntry::Large(entry)) => entry.into_mut(),
        }
    }
}
