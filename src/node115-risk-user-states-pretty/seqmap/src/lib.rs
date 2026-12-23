//! Utility collections for the RE-007 / 3916 clearinghouse pretty-writer probe (project-authored, MIT).
//!
//! SeqMap is an IndexMap written as a sequence of pairs and L1Map is the two-store map
//! (BTreeMap or VecDeque of rows) written as a sequence. They live in their own crate, as
//! upstream utility types would. Only their out-of-line writers are reached from the compared
//! functions, so their bodies are stand-ins, not claims about the node's code.
use indexmap::IndexMap;
use serde::{Serialize, Serializer};

pub struct SeqMap<K, V, S = std::hash::RandomState>(pub IndexMap<K, V, S>);

impl<K, V, S> SeqMap<K, V, S> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<K: Serialize, V: Serialize, S> Serialize for SeqMap<K, V, S> {
    #[inline]
    fn serialize<Z: Serializer>(&self, s: Z) -> Result<Z::Ok, Z::Error> {
        s.collect_seq(self.0.iter())
    }
}

/// Generic skip predicate (a monomorphic `*x == 0` threads the empty-struct path differently).
pub fn is_default<T: Default + PartialEq>(x: &T) -> bool {
    *x == T::default()
}

pub mod l1 {


use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}

impl<K: PartialEq, V: PartialEq> PartialEq for L1Map<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        L1Map::Small(VecDeque::new())
    }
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
    pub fn len(&self) -> usize {
        match self {
            L1Map::Large(m) => m.len(),
            L1Map::Small(d) => d.len(),
        }
    }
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


    impl<K, V> L1Map<K, V> { pub fn is_empty(&self) -> bool { match self { L1Map::Large(m) => m.is_empty(), L1Map::Small(d) => d.is_empty() } } }
}
pub use l1::L1Map;

/// Price newtype of the open-order tracker PerpData (node 115 0x4484470 and 0x517d8b0): a nonzero
/// u64 (PerpData puts p at offset 0, which needs the niche). Its Serialize is #[inline] and writes
/// the u64, so the shared p entry (0x464a3c0) inlines it and calls the out-of-line itoa formatter,
/// as in node 115. The name is a stand-in.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Px(pub std::num::NonZeroU64);
impl serde::Serialize for Px {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0.get())
    }
}
