//! A sorted map: a deque up to 64 entries, a B-tree above. It returns to a deque below 32.
use std::collections::{BTreeMap, VecDeque};

mod entry;
use entry::Entry;

const MAX_SMALL: usize = 64;
const MIN_LARGE: usize = 32;

pub struct L1Map<K, V> {
    entries: Entries<K, V>,
}

enum Entries<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self { entries: Entries::Small(VecDeque::new()) }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn len(&self) -> usize {
        match &self.entries {
            Entries::Small(rows) => rows.len(),
            Entries::Large(tree) => tree.len(),
        }
    }

    pub fn last(&self) -> Option<(&K, &V)> {
        match &self.entries {
            Entries::Small(rows) => rows.back().map(|(k, v)| (k, v)),
            Entries::Large(tree) => tree.last_key_value(),
        }
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn pop_first(&mut self) -> Option<(K, V)> {
        let first = match &mut self.entries {
            Entries::Small(rows) => rows.pop_front(),
            Entries::Large(tree) => tree.pop_first(),
        };
        self.shrink();
        first
    }

    #[inline]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.entry(key) {
            Entry::Occupied(entry) => Some(entry.insert(value)),
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
        }
    }

    fn shrink(&mut self) {
        if let Entries::Large(tree) = &mut self.entries {
            if tree.len() < MIN_LARGE {
                self.entries = Entries::Small(std::mem::take(tree).into_iter().collect());
            }
        }
    }
}
