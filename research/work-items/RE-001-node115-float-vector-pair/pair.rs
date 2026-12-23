//! #115 MessagePack probe for a borrowed key and a Vec<f64> value.
//! Map shape from RE-009-node115-abci-rmp-l1map-token-pxs-serialize-field.
use serde::{Serialize, Serializer};
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Values<'a>(&'a Vec<f64>);
impl Serialize for Values<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter())
    }
}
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
impl<K: Serialize> Serialize for L1Map<K, Vec<f64>> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(IterWrap(self.iter()).map(|(k, v)| (k, Values(v))))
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
type Owned = rmp_serde::Serializer<Vec<u8>>;
fn main() {
    black_box(<L1Map<u64, Vec<f64>>>::serialize::<&mut Owned> as *const ());
    black_box(Vec::<u8>::reserve as *const ());

    black_box(<(u64, u64)>::serialize::<&mut Owned> as *const ());
    black_box(<(u64, String)>::serialize::<&mut Owned> as *const ());
    black_box(<VecDeque<(&u64, &String)>>::serialize::<&mut Owned> as *const ());
    black_box(<VecDeque<(&u64, &u64)>>::serialize::<&mut Owned> as *const ());
    black_box(<BTreeMap<u64, u64>>::serialize::<&mut Owned> as *const ());
    black_box(<VecDeque<(&u64, Values)>>::serialize::<&mut Owned> as *const ());
    black_box(<Vec<(&u64, Values)>>::serialize::<&mut Owned> as *const ());
    black_box(rmp::encode::write_array_len::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_uint::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_str::<Vec<u8>> as *const ());
}
