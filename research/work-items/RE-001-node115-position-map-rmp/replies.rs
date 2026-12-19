//! #115 RMP writer for the p field of the perpetual user state.
//! Map shape from RE-009-node115-abci-rmp-l1map-token-pxs-serialize-field.
use serde::{Serialize, Serializer};
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum L1Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(i) => i.next().map(|(k, v)| (k, v)),
            Self::Large(i) => i.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(i) => i.size_hint(),
            Self::Large(i) => i.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1Iter<'_, K, V> {
        match self {
            Self::Small(d) => L1Iter::Small(d.iter()),
            Self::Large(m) => L1Iter::Large(m.iter()),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(IterWrap(self.iter()))
    }
}
pub struct IterWrap<'a, K, V>(pub L1Iter<'a, K, V>);
impl<'a, K, V> Iterator for IterWrap<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}
impl<K: PartialEq, V: PartialEq> PartialEq for L1Map<K, V> {
    #[inline(never)]
    fn eq(&self, b: &Self) -> bool {
        self.iter().eq(b.iter())
    }
}
fn empty<T: Default + PartialEq>(x: &T) -> bool {
    *x == T::default()
}
#[derive(Serialize)]
pub struct PositionMap {
    #[serde(skip_serializing_if = "empty")]
    p: L1Map<u64, [u64; 8]>,
    #[serde(skip_serializing_if = "empty")]
    n: usize,
}
type Owned = rmp_serde::Serializer<Vec<u8>>;
fn main() {
    black_box(Vec::<u64>::reserve as *const ());
    black_box(Vec::<u8>::reserve as *const ());
    black_box(PositionMap::serialize::<&mut Owned> as *const ());
    black_box(rmp::encode::write_map_len::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_array_len::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_uint::<Vec<u8>> as *const ());
}
