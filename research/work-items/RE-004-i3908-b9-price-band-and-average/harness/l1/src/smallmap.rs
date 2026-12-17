#![forbid(unsafe_code)]
//! Sorted map kept in a deque while small and in a B-tree afterwards.

use std::collections::{BTreeMap, VecDeque};

pub(crate) enum SmallMap<V> {
    Deque(VecDeque<(usize, V)>),
    Tree(BTreeMap<usize, V>),
}

/// Boundary for the deque searches `0x4556d70` and `0x455cb20`.
#[inline(never)]
pub(crate) fn search<V>(entries: &VecDeque<(usize, V)>, key: &usize) -> Result<usize, usize> {
    entries.binary_search_by(|entry| entry.0.cmp(key))
}

impl<V> SmallMap<V> {
    pub(crate) fn get(&self, key: usize) -> Option<&V> {
        match self {
            Self::Tree(tree) => tree.get(&key),
            Self::Deque(entries) => match search(entries, &key) {
                Ok(index) => entries.get(index).map(|entry| &entry.1),
                Err(_) => None,
            },
        }
    }

    pub(crate) fn contains(&self, key: usize) -> bool {
        self.get(key).is_some()
    }

    pub(crate) fn has(&self, key: usize) -> bool {
        match self {
            Self::Tree(tree) => tree.contains_key(&key),
            Self::Deque(entries) => search(entries, &key).is_ok_and(|index| index < entries.len()),
        }
    }

    pub(crate) fn first(&self) -> Option<&V> {
        match self {
            Self::Tree(tree) => tree.first_key_value().map(|(_, value)| value),
            Self::Deque(entries) => entries.front().map(|entry| &entry.1),
        }
    }
}
