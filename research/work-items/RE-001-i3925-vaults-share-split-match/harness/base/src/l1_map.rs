//! The small-or-large map of the followers: a sorted ring below a size limit, a B-tree above it.
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    fn position(ring: &VecDeque<(K, V)>, key: &K) -> Option<usize> {
        ring.binary_search_by(|(k, _)| k.cmp(key)).ok()
    }

    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(ring) => Self::position(ring, key).and_then(|i| ring.get(i)).map(|(_, v)| v),
            Self::Large(tree) => tree.get(key),
        }
    }

    #[inline]
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Small(ring) => Self::position(ring, key).and_then(|i| ring.get_mut(i)).map(|(_, v)| v),
            Self::Large(tree) => tree.get_mut(key),
        }
    }
}
