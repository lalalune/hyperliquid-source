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

impl SmallMap<crate::ledger::Balance> {
    pub(crate) fn total(&self, key: usize) -> u64 {
        let balance = match self {
            Self::Tree(tree) => tree.get(&key),
            Self::Deque(entries) => search(entries, &key).ok().and_then(|index| entries.get(index)).map(|entry| &entry.1),
        };
        balance.map_or(0, |balance| balance.total)
    }

    pub(crate) fn available(&self, key: usize) -> u64 {
        let balance = match self {
            Self::Tree(tree) => tree.get(&key),
            Self::Deque(entries) => search(entries, &key).ok().and_then(|index| entries.get(index)).map(|entry| &entry.1),
        };
        balance.map_or(0, |balance| balance.available())
    }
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
}
