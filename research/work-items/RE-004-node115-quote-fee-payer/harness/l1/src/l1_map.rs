// SPDX-License-Identifier: MIT
//! Subset of the repository model src/node115-base/src/l1_map.rs (node 115 base/src/l1_map):
//! the map, get and iter. Only change: get carries #[inline], so that every codegen unit
//! has its own copy and the lookups are inlined before loop unswitching, as in 0x54e46c0
//! (inference from the target's inlined lookup in its unswitched copy; see README).

use std::collections::{btree_map, BTreeMap, VecDeque};

/// Hybrid sorted map backed by `VecDeque<(K, V)>` when small and `BTreeMap<K, V>` when large.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }
}

/// Borrow the sorted rows without converting storage. The two backing iterators
/// correspond to the branches in the #115 weight fold at 0x422e280.
pub enum Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Large(rows) => rows.next(),
        }
    }

    // The child-peer sequence writer at 0x504582c uses the remaining
    // lengths of both ring spans or the tree iterator's remaining count.
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline(always)]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
}
