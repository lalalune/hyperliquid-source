//! `L1Map`, node #115 `base/src/l1_map/mod.rs`: a sorted ring while small, a tree when large. MIT.
//! Only what the insert of a margin table needs. Policy as in RE-001-node115-foundation-l1map-insert-inlined.
pub mod entry;

use entry::{Entry, OccupiedEntry, VacantEntry};
use std::collections::{btree_map, BTreeMap, VecDeque};

const SMALL_CAPACITY_THRESHOLD: usize = 64;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn new() -> Self {
        Self::Small(VecDeque::new())
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Small(rows) => rows.len(),
            Self::Large(tree) => tree.len(),
        }
    }

    #[inline]
    pub fn last_key_value(&self) -> Option<(&K, &V)> {
        match self {
            Self::Small(rows) => rows.back().map(|row| (&row.0, &row.1)),
            Self::Large(tree) => tree.last_key_value(),
        }
    }

    #[inline]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.entry(key) {
            Entry::Occupied(mut entry) => Some(entry.insert(value)),
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
        }
    }

    #[inline]
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.demote_if_small(SMALL_CAPACITY_THRESHOLD / 2);

        let position = if let Self::Small(rows) = self {
            let position = rows.binary_search_by(|(k, _)| k.cmp(&key));
            if position.is_err() && rows.len() >= SMALL_CAPACITY_THRESHOLD {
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

    #[inline]
    fn demote_if_small(&mut self, minimum: usize) {
        if let Self::Large(tree) = self {
            if tree.len() < minimum {
                *self = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
    }
}
