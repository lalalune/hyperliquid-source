//! Independent model of the ordered map of node #115 as rmp-serde writes it; only machine code is compared.
//! A map is a ring of pairs while it is small and a tree when it is large. It is written as a sequence of pairs.
use serde::ser::Serializer;
use serde::Serialize;
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::slice;

pub enum RingMap<K, V> { Large(BTreeMap<K, V>), Small(VecDeque<(K, V)>) }
/// The two slices of a ring, front first.
pub struct Ring<'a, T> { front: slice::Iter<'a, T>, back: slice::Iter<'a, T> }
impl<'a, T> Iterator for Ring<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<&'a T> {
        match self.front.next() {
            Some(x) => Some(x),
            None => { std::mem::swap(&mut self.front, &mut self.back); self.front.next() }
        }
    }
}
pub enum RingIter<'a, K, V> { Small(Ring<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for RingIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> { match self { Self::Large(i) => i.next(), Self::Small(i) => i.next().map(|(k, v)| (k, v)) } }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = match self { Self::Large(i) => i.len(), Self::Small(i) => i.front.len() + i.back.len() };
        (n, Some(n))
    }
}
impl<K: Serialize, V: Serialize> Serialize for RingMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(match self {
            Self::Large(m) => RingIter::Large(m.iter()),
            Self::Small(d) => { let (a, b) = d.as_slices(); RingIter::Small(Ring { front: a.iter(), back: b.iter() }) }
        })
    }
}
impl<K, V> Default for RingMap<K, V> { fn default() -> Self { Self::Small(VecDeque::new()) } }

macro_rules! hexid { ($($n:ident)*) => { $(
    /// A 20-byte hash, written as 0x-prefixed hex text by impl-serde.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct $n(pub [u8; 20]);
    impl Serialize for $n {
        #[inline]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s) }
    }
)* } }
hexid!(User H20);
/// The key of the target: a serde newtype over the hash.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct B20(pub H20);
#[derive(Serialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Text(pub String);
#[derive(Serialize)]
pub struct Inner { pub x: u64, pub y: u64 }
/// The map in a struct with a flattened part, which also needs the buffered writers.
#[derive(Serialize)]
pub struct Flat<A> { pub a: A, pub b: A, #[serde(flatten)] pub inner: Inner }
#[inline(never)]
pub fn write<T: Serialize>(v: &T) {
    let _ = std::hint::black_box(rmp_serde::to_vec(v));
    let _ = std::hint::black_box(rmp_serde::to_vec_named(v));
}
