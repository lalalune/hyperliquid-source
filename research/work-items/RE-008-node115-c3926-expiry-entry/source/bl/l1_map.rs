//! The entry view of `base/src/l1_map/entry.rs`: a sorted `VecDeque` when small, a `BTreeMap` when large.
use std::collections::{BTreeMap, VecDeque, btree_map};

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self { Self::Small(VecDeque::new()) }
}
impl<K: Ord, V> L1Map<K, V> {
    /// Stand-in: #115 also changes the form here.
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        match self {
            Self::Small(map) => match map.binary_search_by(|(k, _)| k.cmp(&key)) {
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

pub enum Entry<'a, K, V> { Vacant(VacantEntry<'a, K, V>), Occupied(OccupiedEntry<'a, K, V>) }
pub enum VacantEntry<'a, K, V> {
    Small { map: &'a mut VecDeque<(K, V)>, idx: usize, key: K },
    Large(btree_map::VacantEntry<'a, K, V>),
}
pub enum OccupiedEntry<'a, K, V> {
    Small { map: &'a mut VecDeque<(K, V)>, idx: usize },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    #[inline(always)]
    pub fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { map, idx } => &mut map.get_mut(idx).expect("Out of bounds access").1,
            Self::Large(entry) => entry.into_mut(),
        }
    }
}
impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    #[inline(always)]
    pub fn insert(self, value: V) -> &'a mut V { self.insert_entry(value).into_mut() }
    #[inline(always)]
    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                OccupiedEntry::Small { map, idx }
            }
            Self::Large(vacant) => OccupiedEntry::Large(vacant.insert_entry(value)),
        }
    }
}
impl<'a, K: Ord, V> Entry<'a, K, V> {
    /// Computes a value only when the key is absent.
    #[inline(never)] // scaffolding: one caller here
    pub fn or_insert_with<F: FnOnce() -> V>(self, make_value: F) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert(make_value()),
        }
    }
}
