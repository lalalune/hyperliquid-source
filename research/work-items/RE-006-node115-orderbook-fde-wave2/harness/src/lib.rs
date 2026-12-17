#![forbid(unsafe_code)]
//! External-crate hybrid Small-VecDeque / Large-BTreeMap container (`l1_map`)
//! used by `TwapTracker::user_to_id_to_state` and `TwapTracker::user_to_id_to_waiting`.

use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque};

pub enum ExtHybridMap<K, V> {
    BTree(BTreeMap<K, V>),
    Deque(VecDeque<(K, V)>),
}

enum ExtHybridMapIterInner<'a, K, V> {
    BTree(std::collections::btree_map::Iter<'a, K, V>),
    Deque(std::collections::vec_deque::Iter<'a, (K, V)>),
}

pub struct ExtHybridMapIter<'a, K, V>(ExtHybridMapIterInner<'a, K, V>);

impl<'a, K, V> Iterator for ExtHybridMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            ExtHybridMapIterInner::BTree(it) => it.next(),
            ExtHybridMapIterInner::Deque(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            ExtHybridMapIterInner::BTree(it) => it.size_hint(),
            ExtHybridMapIterInner::Deque(it) => it.size_hint(),
        }
    }
}

impl<'a, K, V> ExactSizeIterator for ExtHybridMapIter<'a, K, V> {
    fn len(&self) -> usize {
        match &self.0 {
            ExtHybridMapIterInner::BTree(it) => it.len(),
            ExtHybridMapIterInner::Deque(it) => it.len(),
        }
    }
}

impl<K, V> ExtHybridMap<K, V> {
    #[inline]
    pub fn iter(&self) -> ExtHybridMapIter<'_, K, V> {
        let inner = match self {
            ExtHybridMap::BTree(m) => ExtHybridMapIterInner::BTree(m.iter()),
            ExtHybridMap::Deque(d) => ExtHybridMapIterInner::Deque(d.iter()),
        };
        ExtHybridMapIter(inner)
    }
}

impl<K: Serialize, V: Serialize> Serialize for ExtHybridMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.iter())
    }
}
