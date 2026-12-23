#![forbid(unsafe_code)]
//! Separate path crate for `L1Map` and `BucketGuard` (Node #115 `base` crate). L1Map is written as a sequence
//! of (key, value) pairs: #115 0x2269110 starts with write_array_len and writes each entry as a 2-element array.

use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}

enum L1MapIterInner<'a, K, V> {
    Large(std::collections::btree_map::Iter<'a, K, V>),
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
}

pub struct L1MapIter<'a, K, V>(L1MapIterInner<'a, K, V>);

impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            L1MapIterInner::Large(it) => it.next(),
            L1MapIterInner::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            L1MapIterInner::Large(it) => it.size_hint(),
            L1MapIterInner::Small(it) => it.size_hint(),
        }
    }
}

impl<'a, K, V> ExactSizeIterator for L1MapIter<'a, K, V> {
    fn len(&self) -> usize {
        match &self.0 {
            L1MapIterInner::Large(it) => it.len(),
            L1MapIterInner::Small(it) => it.len(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        let inner = match self {
            L1Map::Large(m) => L1MapIterInner::Large(m.iter()),
            L1Map::Small(d) => L1MapIterInner::Small(d.iter()),
        };
        L1MapIter(inner)
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[derive(Serialize, Clone, Copy)]
pub struct BucketGuard {
    pub last_bucket: u64,
    pub bucket_millis: std::num::NonZeroU64,
}
