// SPDX-License-Identifier: MIT
//! The hybrid map of src/node115-base/src/l1_map.rs, reduced to what the vote tracker uses.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Self::Large(rows) => rows.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}

impl<K, V> Default for L1Map<K, V> {
    #[inline]
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

impl<K, V> L1Map<K, V> {
    fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        let rows = match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        };
        rows.map(|(k, v)| (k, v))
    }
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, v)| v)
    }
}

/// Position of a key in the compact rows. It never writes, but it takes the rows by exclusive reference: only then does the
/// caller read the tag of the map again after the call, as the node does. With `&VecDeque` 2,985 bytes result.
#[inline(never)]
fn position<K: Ord, V>(rows: &mut VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(tree) => tree.contains_key(key),
        }
    }
    pub fn has(&mut self, key: &K) -> bool {
        match self {
            Self::Small(rows) => position(rows, key).is_ok(),
            Self::Large(tree) => tree.contains_key(key),
        }
    }
}
