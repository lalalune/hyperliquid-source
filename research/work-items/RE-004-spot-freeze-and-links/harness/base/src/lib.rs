//! The two-way map of the harness.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

/// A small map kept in key order, or a tree.
pub enum L1Map<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}

pub enum Iter<'a, K, V> {
    Large(btree_map::Iter<'a, K, V>),
    Small(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Large(tree) => tree.next(),
            Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Large(tree) => tree.get(key),
            Self::Small(rows) => {
                let idx = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                rows.get(idx).map(|(_, value)| value)
            }
        }
    }
    #[inline]
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(tree) => tree.contains_key(key),
        }
    }
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(tree) => Iter::Large(tree.iter()),
        }
    }
    /// Stands for 0x4dd4180, which has its own packet.
    #[inline(never)]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self {
            Self::Small(rows) => {
                rows.push_back((key, value));
                None
            }
            Self::Large(tree) => tree.insert(key, value),
        }
    }
}
