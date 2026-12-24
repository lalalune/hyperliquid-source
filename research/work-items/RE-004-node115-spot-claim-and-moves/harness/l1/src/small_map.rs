#![forbid(unsafe_code)]
//! Sorted map kept in a deque while small and in a B-tree afterwards.

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub enum SmallMap {
    Deque(VecDeque<(usize, u64)>),
    Tree(BTreeMap<usize, u64>),
}

/// Boundary for `0x45547e0`: binary search of the sorted deque. Its address is
/// taken in `anchor`, which keeps the key a reference.
#[inline(never)]
pub(crate) fn search(entries: &VecDeque<(usize, u64)>, key: &usize) -> Result<usize, usize> {
    crate::state::boundary();
    entries.binary_search_by(|entry| entry.0.cmp(key))
}

impl SmallMap {
    pub(crate) fn get(&self, key: &usize) -> Option<&u64> {
        match self {
            Self::Tree(tree) => tree.get(key),
            Self::Deque(entries) => match search(entries, key) {
                Ok(index) => entries.get(index).map(|entry| &entry.1),
                Err(_) => None,
            },
        }
    }
}

#[inline(never)]
pub(crate) fn other_get(map: &SmallMap, key: usize) -> Option<&u64> {
    map.get(&key)
}

#[inline(never)]
pub fn anchor() {
    black_box(search as fn(&VecDeque<(usize, u64)>, &usize) -> Result<usize, usize>);
    black_box(other_get as fn(&SmallMap, usize) -> Option<&u64>);
}
