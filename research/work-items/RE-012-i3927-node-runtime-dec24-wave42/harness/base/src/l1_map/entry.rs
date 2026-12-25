//! The places of a key in the map.
use super::{Entries, L1Map, MAX_SMALL};
use std::collections::{btree_map, VecDeque};

pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

pub enum VacantEntry<'a, K, V> {
    Small { rows: &'a mut VecDeque<(K, V)>, index: usize, key: K },
    Large(btree_map::VacantEntry<'a, K, V>),
}

pub enum OccupiedEntry<'a, K, V> {
    Small { rows: &'a mut VecDeque<(K, V)>, index: usize },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.shrink();
        let place = if let Entries::Small(rows) = &mut self.entries {
            let place = rows.binary_search_by(|(k, _)| k.cmp(&key));
            if place.is_err() && rows.len() >= MAX_SMALL {
                self.entries = Entries::Large(std::mem::take(rows).into_iter().collect());
            }
            Some(place)
        } else {
            None
        };
        match &mut self.entries {
            Entries::Small(rows) => match place.expect("searched") {
                Ok(index) => Entry::Occupied(OccupiedEntry::Small { rows, index }),
                Err(index) => Entry::Vacant(VacantEntry::Small { rows, index, key }),
            },
            Entries::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),
            },
        }
    }
}

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    pub fn insert(self, value: V) -> V {
        std::mem::replace(self.into_mut(), value)
    }

    #[inline(always)]
    pub fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { rows, index } => row_value(rows, index),
            Self::Large(entry) => entry.into_mut(),
        }
    }
}

/// The one bounds check that every place in the deque shares.
#[inline]
fn row_value<'a, K, V>(rows: &'a mut VecDeque<(K, V)>, index: usize) -> &'a mut V {
    &mut rows.get_mut(index).expect("Out of bounds access").1
}

impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    #[inline(always)]
    pub fn insert(self, value: V) -> &'a mut V {
        match self.insert_entry(value) {
            OccupiedEntry::Small { rows, index } => row_value(rows, index),
            OccupiedEntry::Large(entry) => entry.into_mut(),
        }
    }

    #[inline(always)]
    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        if let Self::Small { rows, index, key } = self {
            rows.insert(index, (key, value));
            return OccupiedEntry::Small { rows, index };
        }
        let Self::Large(entry) = self else { unreachable!() };
        OccupiedEntry::Large(entry.insert_entry(value))
    }
}
