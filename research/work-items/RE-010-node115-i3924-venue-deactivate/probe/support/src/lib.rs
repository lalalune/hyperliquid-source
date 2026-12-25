//! Definitions the probe imports from another crate.
#![forbid(unsafe_code)]
use chrono::{NaiveDateTime, TimeDelta};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Advance a timestamp, stopping at the last representable instant.
pub fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}

/// Sorted ring with the search kept as a call (0x4554ae0 in the target).
pub struct Ring<K, V>(pub VecDeque<(K, V)>);

impl<K: Ord, V> Ring<K, V> {
    #[inline(never)]
    pub fn search(&self, key: &K) -> Result<usize, usize> {
        black_box(key);
        self.0.binary_search_by(|row| row.0.cmp(key))
    }
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let at = self.search(key).ok()?;
        self.0.get_mut(at).map(|row| &mut row.1)
    }
}

pub enum Map<K, V> {
    Tree(BTreeMap<K, V>),
    Ring(Ring<K, V>),
}

impl<K: Ord, V> Map<K, V> {
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Map::Tree(tree) => tree.get_mut(key),
            Map::Ring(ring) => ring.get_mut(key),
        }
    }
}

