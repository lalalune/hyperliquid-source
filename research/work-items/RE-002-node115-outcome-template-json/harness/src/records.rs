//! Value types and the small/large map. The module is large, so it is a codegen unit of its own, as the node's modules are.
//! `W<N>` stands for a payload whose writer is a separate function: only size and alignment are meant.
use serde::{ser::SerializeMap, Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub struct W<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for W<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.as_slice().serialize(s) }
}

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self { Self::Small(d) => Iter::Small(d.iter()), Self::Large(t) => Iter::Large(t.iter()) }
    }
}
#[inline(never)]
fn tree_next<'a, K, V>(t: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> { t.next() }
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Small(d) => d.next().map(|(k, v)| (k, v)), Self::Large(t) => tree_next(t) }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Small(d) => d.size_hint(), Self::Large(t) => t.size_hint() }
    }
}
/// The iterator handed to the row writer as one value.
pub struct Rows<T>(pub T);
#[cfg_attr(not(r0), inline(never))]
#[cfg_attr(r0, inline)]
fn collect<K: Serialize, V: Serialize, S: Serializer>(s: S, rows: Rows<Iter<'_, K, V>>) -> Result<S::Ok, S::Error> { s.collect_seq(rows.0) }
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let it = match self { Self::Small(d) => Iter::Small(d.iter()), Self::Large(t) => Iter::Large(t.iter()) };
        collect(s, Rows(it))
    }
}
/// The same map whose writer hands its rows to the serializer without a function in between.
pub struct Direct<K, V>(pub L1Map<K, V>);
impl<K: Serialize, V: Serialize> Serialize for Direct<K, V> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let it = match &self.0 { L1Map::Small(d) => Iter::Small(d.iter()), L1Map::Large(t) => Iter::Large(t.iter()) };
        s.rows(Rows(it))
    }
}
/// The row writer as a method of the serializer: it then belongs to the codegen unit of `serde_json::ser`, where the callers are.
trait CollectRows: Serializer {
    fn rows<K: Serialize, V: Serialize>(self, rows: Rows<Iter<'_, K, V>>) -> Result<Self::Ok, Self::Error>;
}
impl<S: Serializer> CollectRows for S {
    #[inline(never)]
    fn rows<K: Serialize, V: Serialize>(self, rows: Rows<Iter<'_, K, V>>) -> Result<S::Ok, S::Error> { self.collect_seq(rows.0) }
}
#[cfg(r1)] pub type Inner<K, V> = Direct<K, V>;
#[cfg(not(r1))] pub type Inner<K, V> = L1Map<K, V>;

/// A point in time writes itself as text.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InnerTime(pub [u32; 3]);
impl std::fmt::Display for InnerTime {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{}:{}:{}", self.0[0], self.0[1], self.0[2]) }
}
impl Serialize for InnerTime {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&&self) }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub InnerTime);
impl Serialize for Time {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) }
}
/// Derived integer newtypes: their writers are separate functions.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct N64(pub u64);
/// A text newtype.
#[derive(Serialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name(pub String);
#[derive(Serialize)]
pub struct OraclePxs { pub pxs2: Vec<[[u64; 4]; 3]> }
/// Further integer newtypes: number writers with several users in one module stay separate functions.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct M64(pub u64);
/// A queue behind its own writer: it passes `iter()`, not the deque, to `collect_seq`.
pub struct Queue<T>(pub VecDeque<T>);
impl<T: Serialize> Serialize for Queue<T> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.0.iter()) }
}
/// A wide record. Many of them make this module a large codegen unit of its own, as the node's modules are.
pub struct Wide<const K: usize>(pub [u64; 32]);
macro_rules! fields { ($m:ident $s:ident $($i:literal)*) => { $( $m.serialize_entry(stringify!($i), &$s.0[($i * K) % 32])?; )* } }
impl<const K: usize> Serialize for Wide<K> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(None)?;
        fields!(m self 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
        m.end()
    }
}

// 0x-prefixed hex of 20- and 32-byte values, after impl-serde 0.4.0 (MIT/Apache-2.0, Parity Technologies).
static CHARS: &[u8] = b"0123456789abcdef";
fn to_hex_raw<'a>(v: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    assert!(v.len() > 1 + bytes.len() * 2);
    v[0] = b'0';
    v[1] = b'x';
    let mut idx = 2;
    let first_nibble = bytes[0] >> 4;
    if first_nibble != 0 || !skip_leading_zero {
        v[idx] = CHARS[first_nibble as usize];
        idx += 1;
    }
    v[idx] = CHARS[(bytes[0] & 0xf) as usize];
    idx += 1;
    for &byte in bytes.iter().skip(1) {
        v[idx] = CHARS[(byte >> 4) as usize];
        v[idx + 1] = CHARS[(byte & 0xf) as usize];
        idx += 2;
    }
    // SAFETY: every written byte is ASCII.
    unsafe { core::str::from_utf8_unchecked(&v[0..idx]) }
}
#[inline(never)]
pub fn serialize_raw<S: Serializer>(slice: &mut [u8], bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() { s.serialize_str("0x") } else { s.serialize_str(to_hex_raw(slice, bytes, false)) }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Addr(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);
impl Serialize for Addr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { serialize_raw(&mut [0u8; 42], &self.0, s) }
}
impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { serialize_raw(&mut [0u8; 66], &self.0, s) }
}
