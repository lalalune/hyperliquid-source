#![forbid(unsafe_code)]
//! Separate path crate defining `L1Map` (mirroring `base/src/l1_map` in Node #115's crate graph).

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
        s.collect_map(self.iter())
    }
}

pub struct L1MapInline<K, V>(pub L1Map<K, V>);
impl<K: Serialize, V: Serialize> Serialize for L1MapInline<K, V> {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.0.iter())
    }
}

pub enum L1Set<T> {
    Large(std::collections::BTreeSet<T>),
    Small(VecDeque<T>),
}
enum L1SetIterInner<'a, T> {
    Large(std::collections::btree_set::Iter<'a, T>),
    Small(std::collections::vec_deque::Iter<'a, T>),
}
pub struct L1SetIter<'a, T>(L1SetIterInner<'a, T>);
impl<'a, T> Iterator for L1SetIter<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            L1SetIterInner::Large(it) => it.next(),
            L1SetIterInner::Small(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            L1SetIterInner::Large(it) => it.size_hint(),
            L1SetIterInner::Small(it) => it.size_hint(),
        }
    }
}
impl<T> L1Set<T> {
    #[inline]
    pub fn iter(&self) -> L1SetIter<'_, T> {
        let inner = match self {
            L1Set::Large(m) => L1SetIterInner::Large(m.iter()),
            L1Set::Small(d) => L1SetIterInner::Small(d.iter()),
        };
        L1SetIter(inner)
    }
}
impl<T: Serialize> Serialize for L1Set<T> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}
