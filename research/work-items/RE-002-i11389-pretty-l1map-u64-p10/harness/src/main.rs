//! Monomorphisations of serde_json 1.0.154 sequence writers over L1Map-shaped containers.
//! Harness of RE-002-i11389-pretty-l1map-str-p10 with pretty L1Map<H128B, u64> and L1Map<u64, chrono::NaiveDateTime>
//! writers and two compact u64 users, which keep the itoa u64 writer out of line as in the node.
use json_seq_ext::{I1, I2, X1, X2, Z1, Z2};
use serde::{Serialize, Serializer};
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
use std::marker::PhantomData;

/// Writes 0x and the digits of bytes, in the shape of the impl-serde 0.4.0 helper.
pub fn to_hex_raw<'a>(out: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out[0] = b'0';
    out[1] = b'x';
    let mut end = 2;
    for (index, byte) in bytes.iter().enumerate() {
        if index != 0 || !skip_leading_zero || byte >> 4 != 0 {
            out[end] = DIGITS[usize::from(byte >> 4)];
            end += 1;
        }
        out[end] = DIGITS[usize::from(byte & 15)];
        end += 1;
    }
    std::str::from_utf8(&out[..end]).expect("hexadecimal digits are ASCII")
}
#[inline(never)]
pub fn serialize_raw<S: Serializer>(
    text: &mut [u8],
    bytes: &[u8],
    s: S,
) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() {
        s.serialize_str("0x")
    } else {
        s.serialize_str(to_hex_raw(text, bytes, false))
    }
}

/// Wider digests keep the buffer and digest lengths of serialize_raw runtime arguments.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H256(pub [u8; 32]);
impl Serialize for H256 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 66];
        serialize_raw(&mut slice, &self.0, s)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 42];
        serialize_raw(&mut slice, &self.0, s)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unit;
impl Serialize for Unit {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_unit()
    }
}
/// Twelve-byte date-time that is written through its Display form.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp(pub i32, pub u32, pub u32);
impl std::fmt::Display for Stamp {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.0, self.1, self.2)
    }
}
impl Serialize for Stamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
/// Out-of-line payload of N words.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct W<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for W<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(if self.0[0] as usize == N { "a" } else { "b" })
    }
}
/// Out-of-line payload of N half words.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H<const N: usize>(pub [u32; N]);
impl<const N: usize> Serialize for H<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(if self.0[0] as usize == N { "a" } else { "b" })
    }
}

/// Sorted map kept as a ring while small and as a tree when large; written as pairs.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
/// Tree iterator whose step stays out of line, as btree_map::Iter::next does in the node,
/// where many callers share each instance.
pub struct Tree<'a, K, V>(btree_map::Iter<'a, K, V>);
impl<'a, K, V> Iterator for Tree<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

pub enum Iter<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(Tree<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(it) => it.next().map(|(k, v)| (k, v)),
            Self::Tree(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(it) => it.size_hint(),
            Self::Tree(it) => it.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        match self {
            Self::Ring(r) => Iter::Ring(r.iter()),
            Self::Tree(t) => Iter::Tree(Tree(t.iter())),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

/// Integer newtypes of this crate: forwarded by hand and derived.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct N1(pub u64);
impl Serialize for N1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct N2(pub u64);
/// Twelve-byte date-time that is written through its Debug form, as chrono does.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date(pub i32, pub u32, pub u32);
pub struct Wrapped<'a, D: 'a> {
    inner: &'a D,
}
impl<D: std::fmt::Debug> std::fmt::Display for Wrapped<'_, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}
impl std::fmt::Debug for Date {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.0, self.1, self.2)
    }
}
impl Serialize for Date {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&Wrapped { inner: &self })
    }
}
/// Pair as a tuple struct, whose fields may be reordered.
pub struct Row<K, V>(K, V);
impl<K: Serialize, V: Serialize> Serialize for Row<K, V> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTupleStruct;
        let mut t = s.serialize_tuple_struct("Row", 2)?;
        t.serialize_field(&self.0)?;
        t.serialize_field(&self.1)?;
        t.end()
    }
}

/// Out-of-line payload of N + 1 words with a niche, so that a pair struct stores it first.
pub struct P<const N: usize>(pub std::num::NonZeroU64, pub [u64; N]);
impl<const N: usize> Serialize for P<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(if self.1[0] as usize == N { "a" } else { "b" })
    }
}
/// Map kept as a vector of pairs; its iterator is a type of its own.
pub struct VecMap<K, V>(Vec<Row<K, V>>);
pub struct VecMapIter<'a, K, V>(std::slice::Iter<'a, Row<K, V>>);
impl<'a, K, V> Iterator for VecMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|r| (&r.0, &r.1))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
impl<'a, K, V> IntoIterator for &'a VecMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = VecMapIter<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter {
        VecMapIter(self.0.iter())
    }
}
impl<K: Serialize, V: Serialize> Serialize for VecMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self)
    }
}

/// Four-byte date written through its Debug form, as chrono does for its date types.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Day(pub i32);
impl std::fmt::Debug for Day {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl Serialize for Day {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&Wrapped { inner: &self })
    }
}
/// Value written through its first field; the second gives the pair a niche.
pub struct Q<D>(pub D, pub std::num::NonZeroU64);
impl<D: Serialize> Serialize for Q<D> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
/// Value written through its first field, followed by N words that are not written.
pub struct Fw<T, const N: usize>(pub T, pub [u64; N]);
impl<T: Serialize, const N: usize> Serialize for Fw<T, N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
/// Vector of rows with a leading word that is not written; its iterator is a type of its own.
pub struct Rows3<K, V>(pub Vec<(u64, K, V)>);
pub struct Rows3Iter<'a, K, V>(std::slice::Iter<'a, (u64, K, V)>);
impl<'a, K, V> Iterator for Rows3Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|r| (&r.1, &r.2))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
impl<'a, K, V> IntoIterator for &'a Rows3<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Rows3Iter<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter {
        Rows3Iter(self.0.iter())
    }
}
impl<K: Serialize, V: Serialize> Serialize for Rows3<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self)
    }
}
/// Like W, with a tag that makes every use a type of its own.
pub struct G<const N: usize, const T: usize>(pub [u64; N]);
impl<const N: usize, const T: usize> Serialize for G<N, T> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(if self.0[0] as usize == N { "a" } else { "b" })
    }
}

fn emit<T: Serialize>(v: T) {
    let v = black_box(v);
    let _ = black_box(serde_json::to_vec_pretty(&v));
    let _ = black_box(serde_json::to_vec(&v));
}
#[inline(never)]
fn both<K: Serialize + Ord, V: Serialize>() {
    emit(L1Map::<K, V>::Tree(BTreeMap::new()));
    emit(Vec::<(K, V)>::new());
}
macro_rules! words { ($k:ty; $($n:literal)*) => { $(both::<$k, W<$n>>();)* } }
macro_rules! sizes { ($($k:ty),*) => { $(words!($k; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 32 34 36 40);)* } }
macro_rules! vec_maps { ($k:ty; $($n:literal)*) => { $(emit(VecMap::<$k, P<$n>>(Vec::new()));)* } }
macro_rules! scalars { ($k:ty; $($v:ty)*) => { $(both::<$k, $v>();)* } }
macro_rules! all { ($($k:ty),*) => { $(scalars!($k; bool u8 u16 u32 u64 f64 String Unit H160 Stamp H<1> H<2> H<3> H<9> Option<u64> Option<String> Vec<u64> Vec<H160> Vec<String> Vec<W<4>> Vec<W<1>>);)* } }
/// Keys and values that the first set does not have.
#[inline(never)]
fn newtypes() {
    words!(X1; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 18 20 25 30);
    words!(X2; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 18 20 25 30);
    scalars!(X1; X1 X2 u64 bool String Date H160 W<1>);
    scalars!(H160; N1 N2 X1 X2 Date);
    scalars!(W<1>; u64 X1 Date);
    scalars!(W<4>; X1 Date);
    scalars!(H256; bool u64 X1);
    scalars!(PhantomData<u8>; W<8>);
    scalars!(PhantomData<u16>; W<5>);
    emit(Vec::<X1>::new());
    emit(Vec::<Row<X1, X1>>::new());
    scalars!(X1; I1 I2 Z1 Z2);
    scalars!(X2; X1 X2 I1 I2 Z1 Z2);
    scalars!(I1; X1 I1 Z1);
    words!(I1; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 18 20 25 30);
    scalars!(Z1; X1 I1 Z1);
    scalars!(H160; i64 usize I1 I2 Z1 Z2);
    scalars!(u64; i64 usize I1 Z1);
    emit(Vec::<Row<X1, I1>>::new());
    emit(Vec::<Row<X1, Z1>>::new());
    emit(Vec::<Row<Z1, X1>>::new());
    emit(Vec::<Row<I1, X1>>::new());
    emit(Vec::<Z1>::new());
    emit(Vec::<I1>::new());
}
#[inline(never)]
fn pairs() {
    vec_maps!(H160; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32);
    vec_maps!(X1; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32);
    vec_maps!(X2; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32);
}
/// Third set: date and digest keys, nested and wrapped values.
#[inline(never)]
fn wrapped() {
    scalars!(H256; W<8> W<9> W<16>);
    scalars!(Day; X1 X2 u64 N1 W<2> W<4>);
    emit(L1Map::<Date, Vec<G<4, 1>>>::Tree(BTreeMap::new()));
    emit(L1Map::<Date, Vec<G<41, 2>>>::Tree(BTreeMap::new()));
    emit(VecMap::<H160, Q<u64>>(Vec::new()));
    emit(VecMap::<H160, Fw<VecMap<H160, P<4>>, 2>>(Vec::new()));
    emit(Rows3::<u64, X2>(Vec::new()));
    emit(VecMap::<u64, P<4>>(Vec::new()));
}
#[derive(Clone, Copy)]
pub struct H128B(pub [u8; 16]);
impl Serialize for H128B {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut x = [0u8; 34];
        serialize_raw(&mut x, &self.0, s)
    }
}
#[repr(C)]
pub struct R4<K, V>(pub V, pub u64, pub K);
pub struct Rows4<K, V>(pub Vec<R4<K, V>>);
pub struct Rows4Iter<'a, K, V>(std::slice::Iter<'a, R4<K, V>>);
impl<'a, K, V> Iterator for Rows4Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> { self.0.next().map(|r| (&r.2, &r.0)) }
    fn size_hint(&self) -> (usize, Option<usize>) { self.0.size_hint() }
}
impl<'a, K, V> IntoIterator for &'a Rows4<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Rows4Iter<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter { Rows4Iter(self.0.iter()) }
}
impl<K: Serialize, V: Serialize> Serialize for Rows4<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self) }
}
#[inline(never)]
fn rows4() {
    emit(Rows4::<X2, H128B>(Vec::new()));
    emit(Rows4::<H160, Vec<W<7>>>(Vec::new()));
    emit(Rows4::<H160, Vec<W<8>>>(Vec::new()));
}
/// Only three pretty users, so that the String key write is inlined into the L1Map writer as in #115: the
/// Stamp (collect_str) user keeps format_escaped_str_contents out of line, and the H256 user keeps the
/// buffer and digest lengths runtime arguments of serialize_raw.

/// Second user of the u64 writer (build device, not a node type).
#[derive(Serialize)]
pub struct Two { pub a: u64, pub b: u64 }

fn main() {
    let q: L1Map<H128B, u64> = black_box(L1Map::Tree(BTreeMap::new()));
    let _ = black_box(serde_json::to_vec_pretty(&q));
    let k: L1Map<u64, chrono::NaiveDateTime> = black_box(L1Map::Tree(BTreeMap::new()));
    let _ = black_box(serde_json::to_vec_pretty(&k));
    let v: u64 = black_box(7);
    let _ = black_box(serde_json::to_vec(&v));
    let t = black_box(Two { a: 1, b: 2 });
    let _ = black_box(serde_json::to_vec(&t));
    let m: L1Map<String, H160> = black_box(L1Map::Tree(BTreeMap::new()));
    let _ = black_box(serde_json::to_vec_pretty(&m));
    let d = black_box(Stamp(1, 2, 3));
    let _ = black_box(serde_json::to_vec_pretty(&d));
    let h = black_box(H256([1; 32]));
    let _ = black_box(serde_json::to_vec_pretty(&h));
}
