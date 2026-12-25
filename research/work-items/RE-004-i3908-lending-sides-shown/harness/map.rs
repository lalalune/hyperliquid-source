//! Lookup in the node's hybrid map: a sorted ring of rows or a tree.
//! The types follow `src/node115-base/src/l1_map.rs`.
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<V> {
    Small(VecDeque<(usize, V)>),
    #[cfg_attr(not(test), allow(dead_code))]
    Large(BTreeMap<usize, V>),
}

/// Boundary for 0x4556410.
#[inline(never)]
pub fn search<V>(rows: &VecDeque<(usize, V)>, key: &usize) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.0.cmp(key))
}

impl<V> L1Map<V> {
    pub fn get(&self, key: &usize) -> Option<&V> {
        match self {
            Self::Small(rows) => search(rows, key).ok().and_then(|i| rows.get(i).map(|row| &row.1)),
            Self::Large(tree) => tree.get(key),
        }
    }
}
