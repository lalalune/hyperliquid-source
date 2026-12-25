//! Ordered map kept as a ring of pairs while small and as a B-tree when large, and its
//! MessagePack/serde Serialize (a map of pairs). Clean-room model for node #115.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

#[derive(Clone)]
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
            Iter::Large(it) => it.next(),
            Iter::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter_wrap(&self) -> IterWrap<'_, K, V> {
        IterWrap(self.iter())
    }
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            L1Map::Small(d) => Iter::Small(d.iter()),
            L1Map::Large(m) => Iter::Large(m.iter()),
        }
    }
}

impl<K: serde::Serialize, V: serde::Serialize> serde::Serialize for L1Map<K, V> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.iter_wrap())
    }
}
/// Stand-in value: with a u64 key the pair is 208 bytes, the stride of the #115 copies.
/// The real key and value types are not identified here.
pub type V200 = ([u64; 16], [u64; 9]);
pub struct IterWrap<'a, K, V>(pub Iter<'a, K, V>);
impl<'a, K, V> Iterator for IterWrap<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}
