//! Value types. Names are descriptive; only size, alignment and the way a value is written are meant.
use indexmap::IndexMap;
use serde::{Serialize, Serializer};
use std::collections::VecDeque;

/// N words whose writer is a separate function, as the writers of the node's records are.
pub struct W<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for W<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.as_slice().serialize(s) }
}
/// The same with a text in front: its capacity is a niche, so rustc keeps the value ahead of the hash word of a bucket.
pub struct Nw<const N: usize>(pub String, pub [u64; N]);
impl<const N: usize> Serialize for Nw<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.1.as_slice().serialize(s) }
}
/// The same with a flag at the end: the niche is there, so rustc puts the value behind the hash word of a bucket.
pub struct Fw<const N: usize>(pub [u64; N], pub bool);
impl<const N: usize> Serialize for Fw<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.as_slice().serialize(s) }
}
/// Lists written through `collect_seq`, by reference or by iterator.
pub struct List<T>(pub Vec<T>);
impl<T: Serialize> Serialize for List<T> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(&self.0) }
}
pub struct Items<T>(pub Vec<T>);
pub struct Each<'a, T>(std::slice::Iter<'a, T>);
impl<'a, T> Iterator for Each<'a, T> {
    type Item = &'a T;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> { self.0.next() }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) { self.0.size_hint() }
}
impl<T: Serialize> Serialize for Items<T> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(Each(self.0.iter())) }
}
pub struct Loop<T>(pub Vec<T>);
impl<T: Serialize> Serialize for Loop<T> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut q = s.serialize_seq(Some(self.0.len()))?;
        for x in &self.0 { q.serialize_element(x)?; }
        q.end()
    }
}
pub struct Ring<T>(pub VecDeque<T>);
impl<T: Serialize> Serialize for Ring<T> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(&self.0) }
}
/// Words written by hand or read through a cell.
#[derive(Clone, Copy)]
pub struct U64(pub u64);
impl Serialize for U64 {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(self.0) }
}
#[derive(Clone, Copy)]
pub struct G64(pub u64);
impl G64 { #[inline] pub fn get(self) -> u64 { self.0 } }
impl Serialize for G64 {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.get().serialize(s) }
}

/// Map in insertion order, written as a sequence of pairs (what `indexmap::map::serde_seq` does).
pub struct Im<K, V>(pub IndexMap<K, V>);
impl<K: Serialize, V: Serialize> Serialize for Im<K, V> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(&self.0) }
}

/// Same fields as an indexmap 2.x bucket. rustc decides their order: with a 20-byte key it is (value, hash, key), or
/// (hash, value, key) when the last field of the value holds the niche.
pub struct Bucket<K, V> { pub hash: usize, pub key: K, pub value: V }
/// The entries of such a map behind an iterator of (key, value) references whose methods are all inlined early.
pub struct Pm<K, V>(pub Vec<Bucket<K, V>>);
pub struct Pairs<'a, K, V>(std::slice::Iter<'a, Bucket<K, V>>);
impl<'a, K, V> Iterator for Pairs<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> { self.0.next().map(|b| (&b.key, &b.value)) }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) { self.0.size_hint() }
}
impl<K: Serialize, V: Serialize> Serialize for Pm<K, V> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(Pairs(self.0.iter())) }
}

/// Integer newtypes with derived writers.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct N64(pub u64);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid(pub u64);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct M64(pub u64);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I64(pub i64);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct N32(pub u32);
#[derive(Serialize, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Text(pub String);

// 0x-prefixed hex, after impl-serde 0.4.0 (MIT/Apache-2.0, Parity Technologies).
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
macro_rules! digest { ($($n:ident $k:literal $b:literal;)*) => { $(
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct $n(pub [u8; $k]);
    impl Serialize for $n {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { serialize_raw(&mut [0u8; $b], &self.0, s) }
    }
)* } }
digest! { Addr 20 42; Cloid 16 34; Digest 32 66; }

/// A point in time writes itself as text through `collect_str`. That is a second user of `format_escaped_str_contents`, which
/// therefore stays a separate function.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stamp(pub [u32; 3]);
impl std::fmt::Display for Stamp {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{}:{}:{}", self.0[0], self.0[1], self.0[2]) }
}
impl Serialize for Stamp {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&&self) }
}
