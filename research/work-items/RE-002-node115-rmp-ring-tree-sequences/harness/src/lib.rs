//! Independent model of the ordered map of node #115 and of the values it holds; only machine code is compared.
//! A map is a ring of pairs while it is small and a tree when it is large. It is written as a sequence of pairs.
use serde::ser::Serializer;
use serde::Serialize;
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
use std::slice;

/// The ring is read with the standard `VecDeque` iterator.
pub enum DequeMap<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum DequeIter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for DequeIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Small(i) => i.next().map(|(k, v)| (k, v)), Self::Large(i) => i.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Small(i) => i.size_hint(), Self::Large(i) => i.size_hint() }
    }
}
impl<K: Serialize, V: Serialize> Serialize for DequeMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(match self { Self::Small(d) => DequeIter::Small(d.iter()), Self::Large(m) => DequeIter::Large(m.iter()) })
    }
}

/// The ring is read through its two slices.
pub enum RingMap<K, V> { Large(BTreeMap<K, V>), Small(VecDeque<(K, V)>) }
pub struct Ring<'a, T> { front: slice::Iter<'a, T>, back: slice::Iter<'a, T> }
impl<'a, T> Iterator for Ring<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<&'a T> {
        match self.front.next() {
            Some(x) => Some(x),
            None => {
                std::mem::swap(&mut self.front, &mut self.back);
                self.front.next()
            }
        }
    }
}
pub enum RingIter<'a, K, V> { Small(Ring<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for RingIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Large(i) => i.next(), Self::Small(i) => i.next().map(|(k, v)| (k, v)) }
    }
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
impl<K, V> Default for DequeMap<K, V> { fn default() -> Self { Self::Small(VecDeque::new()) } }
impl<K, V> Default for RingMap<K, V> { fn default() -> Self { Self::Small(VecDeque::new()) } }

macro_rules! hexid { ($($n:ident $len:literal $text:literal),*) => { $(
    /// Fixed-size identifier, written as 0x-prefixed hex text by impl-serde.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct $n(pub [u8; $len]);
    impl Serialize for $n {
        #[inline]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            impl_serde::serialize::serialize_raw(&mut [0; $text], &self.0, s)
        }
    }
)* } }
hexid!(User 20 42, Hash 32 66, TokenId 16 34);
macro_rules! bytesid { ($($n:ident $k:literal),*) => { $(
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct $n(pub [u8; $k]);
    impl Serialize for $n {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_bytes(&self.0) }
    }
)* } }
bytesid!(Y12 12, Y20 20, Z20 20, Y32 32);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Id(pub u64);
#[derive(Serialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Text(pub String);

#[derive(Serialize)]
#[serde(rename = "UnvalidatedCollection")]
pub struct Unvalidated<T>(pub T);
#[derive(Serialize)]
#[serde(rename = "SideMap")]
pub struct Sides<T>(pub [T; 2]);
macro_rules! outline { ($($n:ident $k:literal),*) => { $(
    /// Record whose writer is always a call.
    pub struct $n(pub [u64; $k]);
    impl Serialize for $n {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut t = s.serialize_struct(stringify!($n), $k)?;
            for w in self.0.iter() { t.serialize_field("f", w)?; }
            t.end()
        }
    }
)* } }
outline!(N4 4, N8 8, N10 10);
/// Second names over the same payloads: they keep the newtype writer of the payload a shared function.
#[derive(Serialize)]
#[serde(rename = "UnvalidatedVec")]
pub struct Unvalidated2<T>(pub T);
#[derive(Serialize)]
#[serde(rename = "SidesOnly")]
pub struct Sides2<T>(pub [T; 2]);
fn zero(x: &u64) -> bool { *x == 0 }
#[derive(Serialize)]
pub struct Volume { #[serde(rename = "b", skip_serializing_if = "zero")] pub buy: u64, #[serde(rename = "s", skip_serializing_if = "zero")] pub sell: u64 }
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum MarginMode { Normal, NoCross, StrictIsolated }
macro_rules! record { ($($n:ident $k:literal),*) => { $(
    /// Record of words with an out-of-line writer.
    pub struct $n(pub [u64; $k]);
    impl Serialize for $n {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut t = s.serialize_struct(stringify!($n), $k)?;
            for w in self.0.iter() { t.serialize_field("f", w)?; }
            t.end()
        }
    }
)* } }
record!(W2 2, W3 3, W4 4, W5 5, W6 6, W7 7, W8 8, W9 9, W10 10, W11 11, W12 12, W13 13, W14 14, W16 16);

#[derive(Serialize)]
pub enum Quorum<V> { Q(V), N }
/// Vote-tracker values: two sets, or a status and a map of them. `M` is one of the two map types.
macro_rules! votes { ($m:ident, $map:ident) => { pub mod $m {
    use super::*;
    #[derive(Serialize)]
    pub struct ValueState<A, B> { pub vks: $map<A, ()>, pub hvs: $map<B, ()> }
    #[derive(Serialize)]
    pub struct UniqueKeyState<V, A, B> { pub qst: Quorum<V>, pub vts: $map<V, ValueState<A, B>> }
} } }
votes!(deque_votes, DequeMap);
votes!(ring_votes, RingMap);

#[derive(Serialize)]
pub struct Inner { pub x: u64, pub y: u64 }
/// The same map in a struct with a flattened part and in a plain one: the first one also needs the buffered writers.
#[derive(Serialize)]
pub struct Flat<A> { pub a: A, pub b: A, #[serde(flatten)] pub inner: Inner }
#[derive(Serialize)]
pub struct Plain<A> { pub a: A, pub b: A }
#[inline(never)]
pub fn write<T: Serialize>(v: &T) {
    let _ = std::hint::black_box(rmp_serde::to_vec(v));
    let _ = std::hint::black_box(rmp_serde::to_vec_named(v));
}
pub type Set<T> = BTreeSet<T>;
#[macro_export]
macro_rules! flat { ($($M:ident<$K:ty, $V:ty>;)*) => { $(
    write(&std::hint::black_box(Flat::<$M<$K, $V>> { a: Default::default(), b: Default::default(), inner: Inner { x: 1, y: 2 } }));
)* } }
#[macro_export]
macro_rules! plain { ($($M:ident<$K:ty, $V:ty>;)*) => { $(
    write(&std::hint::black_box(Plain::<$M<$K, $V>> { a: Default::default(), b: Default::default() }));
)* } }
