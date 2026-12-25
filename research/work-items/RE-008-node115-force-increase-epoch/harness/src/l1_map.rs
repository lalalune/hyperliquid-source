//! The part of src/node115-base/src/l1_map.rs (`L1Map`) that the epoch step uses.
//! Differences: only the used methods; the search is a named function that stays a call; `into_iter` names the large
//! form first; `get` and the step of the iterator have no inline attribute, so they are inlined at link time only.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn len(&self) -> usize {
        match self {
            Self::Small(rows) => rows.len(),
            Self::Large(rows) => rows.len(),
        }
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => search(rows, key).ok().and_then(|at| rows.get(at)).map(|(_, value)| value),
            Self::Large(rows) => rows.get(key),
        }
    }
}

/// The search of the compact rows. Many functions of the node call it.
#[inline(never)]
pub fn search<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}

pub enum IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(rows) => rows.next(),
        }
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    #[inline]
    fn into_iter(self) -> IntoIter<K, V> {
        match self {
            Self::Large(rows) => IntoIter::Large(rows.into_iter()),
            Self::Small(rows) => IntoIter::Small(rows.into_iter()),
        }
    }
}
