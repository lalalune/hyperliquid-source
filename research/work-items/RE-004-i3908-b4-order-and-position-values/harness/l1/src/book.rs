#![forbid(unsafe_code)]
//! Hybrid sorted map: a sorted deque while small, a B-tree once large.

use std::collections::{BTreeMap, VecDeque};

pub enum Book<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> Book<K, V> {
    pub fn get(&self, k: &K) -> Option<&V> {
        match self {
            Book::Small(d) => {
                let i = d.binary_search_by(|(x, _)| x.cmp(k)).ok()?;
                d.get(i).map(|(_, v)| v)
            }
            Book::Large(m) => m.get(k),
        }
    }
}
