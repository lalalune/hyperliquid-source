//! An ordered map from a 32-byte identifier to a record, written with `rmp_serde::to_vec` and `to_vec_named` as a
//! sequence of pairs. Only the machine code of
//! `<&mut rmp_serde::Serializer<&mut FallibleWriter>>::collect_seq::<RingIter<HashKey, Rec16>>` is compared with
//! node #115. Independent code; type and field names are descriptive and say nothing about the names in the node.
use serde::ser::Serializer;
use serde::Serialize;
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
use std::slice;

/// The ordered map of `RE-002-node115-rmp-ring-tree-sequences`: a tree when it is large, a ring of pairs while it is
/// small, read through the two slices of the ring.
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
hexid!(User 20 42, Hash 32 66);

/// The key: a derived newtype over the identifier. Its writer goes through `serialize_newtype_struct`, which a
/// serializer that accepts only bytes refuses without formatting the identifier.
#[cfg(not(feature = "barekey"))]
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HashKey(pub Hash);
/// Control: the identifier itself as the key.
#[cfg(feature = "barekey")]
pub type HashKey = Hash;

/// The value: a derived record of sixteen words (128 bytes). For a serializer that accepts only bytes its writer is
/// a constant error.
#[cfg(not(feature = "opaque"))]
#[derive(Serialize, Default)]
pub struct Rec16 {
    pub a: u64, pub b: u64, pub c: u64, pub d: u64, pub e: u64, pub f: u64, pub g: u64, pub h: u64,
    pub i: u64, pub j: u64, pub k: u64, pub l: u64, pub m: u64, pub n: u64, pub o: u64, pub p: u64,
}
/// Control: a value whose writer is never opened in its caller, for any serializer.
#[cfg(feature = "opaque")]
#[derive(Default)]
pub struct Rec16(pub [u64; 16]);
#[cfg(feature = "opaque")]
impl Serialize for Rec16 {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut t = s.serialize_struct("Rec16", 16)?;
        for w in self.0.iter() { t.serialize_field("f", w)?; }
        t.end()
    }
}

#[derive(Serialize)]
pub struct Inner { pub x: u64, pub y: u64 }
/// A struct with a flattened part is written through a buffer, a plain one directly.
#[derive(Serialize)]
pub struct Flat<A> { pub a: A, pub b: A, #[serde(flatten)] pub inner: Inner }
#[derive(Serialize)]
pub struct Plain<A> { pub a: A, pub b: A }
#[inline(never)]
pub fn write<T: Serialize>(v: &T) {
    let _ = black_box(rmp_serde::to_vec(v));
    let _ = black_box(rmp_serde::to_vec_named(v));
}

