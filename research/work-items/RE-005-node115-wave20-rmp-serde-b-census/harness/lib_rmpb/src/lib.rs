#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

//! Wave-20 `rmp-serde-b` harness: independently authored container shapes that drive
//! unmodified crates.io `rmp-serde 1.3.0` / `serde 1.0.229` generic encoders.

use serde::ser::{SerializeSeq, SerializeTuple, Serializer};
use serde::Serialize;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

// ---------------------------------------------------------------------------
// Plain fixed-size payload types (size/alignment are the only relevant property).
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Q<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for Q<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut t = serializer.serialize_tuple(N)?;
        for x in &self.0 {
            t.serialize_element(x)?;
        }
        t.end()
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct B<const N: usize>(pub [u8; N]);
impl<const N: usize> Serialize for B<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut t = serializer.serialize_tuple(N)?;
        for x in &self.0 {
            t.serialize_element(x)?;
        }
        t.end()
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct F<const N: usize>(pub [u32; N]);
impl<const N: usize> Serialize for F<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut t = serializer.serialize_tuple(N)?;
        for x in &self.0 {
            t.serialize_element(x)?;
        }
        t.end()
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct H<const N: usize>(pub [u16; N]);
impl<const N: usize> Serialize for H<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut t = serializer.serialize_tuple(N)?;
        for x in &self.0 {
            t.serialize_element(x)?;
        }
        t.end()
    }
}

pub trait Mk: Sized { fn mk(x: u64) -> Self; }
impl<const N: usize> Mk for Q<N> { fn mk(x: u64) -> Self { Q([x; N]) } }
impl<const N: usize> Mk for B<N> { fn mk(x: u64) -> Self { B([x as u8; N]) } }
impl<const N: usize> Mk for F<N> { fn mk(x: u64) -> Self { F([x as u32; N]) } }
impl<const N: usize> Mk for H<N> { fn mk(x: u64) -> Self { H([x as u16; N]) } }
impl Mk for () { fn mk(_x: u64) -> Self {} }
impl Mk for u8 { fn mk(x: u64) -> Self { x as u8 } }
impl Mk for bool { fn mk(x: u64) -> Self { x & 1 == 1 } }
impl Mk for u64 { fn mk(x: u64) -> Self { x } }
impl Mk for String { fn mk(x: u64) -> Self { x.to_string() } }
impl Mk for i64 { fn mk(x: u64) -> Self { x as i64 } }
impl Mk for [u8; 20] { fn mk(x: u64) -> Self { [x as u8; 20] } }

// ---------------------------------------------------------------------------
// Ordered-or-insertion map: BTreeMap or VecDeque of pairs, serialized as a seq of pairs.
// ---------------------------------------------------------------------------
pub enum DMap<K, V> {
    Tree(BTreeMap<K, V>),
    Deque(VecDeque<(K, V)>),
}

pub enum DMapIter<'a, K, V> {
    Deque(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for DMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            DMapIter::Tree(it) => it.next(),
            DMapIter::Deque(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = match self {
            DMapIter::Tree(it) => it.len(),
            DMapIter::Deque(it) => it.len(),
        };
        (n, Some(n))
    }
}

impl<K, V> DMap<K, V> {
    pub fn iter(&self) -> DMapIter<'_, K, V> {
        match self {
            DMap::Tree(m) => DMapIter::Tree(m.iter()),
            DMap::Deque(d) => DMapIter::Deque(d.iter()),
        }
    }
}

impl<K: Serialize, V: Serialize> Serialize for DMap<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}


/// Iterator over a [`VD::DMap`]: pairs from either the tree or the deque.
pub mod dmap_iter {
    use super::*;
    use std::slice;

    /// Two-slice ring-buffer iterator (front slice, then back slice).
    pub struct DqIter<'a, T> {
        i1: slice::Iter<'a, T>,
        i2: slice::Iter<'a, T>,
    }
    impl<'a, T> DqIter<'a, T> {
        pub fn new(d: &'a VecDeque<T>) -> Self {
            let (a, b) = d.as_slices();
            DqIter { i1: a.iter(), i2: b.iter() }
        }
    }
    impl<'a, T> Iterator for DqIter<'a, T> {
        type Item = &'a T;
        fn next(&mut self) -> Option<&'a T> {
            match self.i1.next() {
                Some(val) => Some(val),
                None => {
                    std::mem::swap(&mut self.i1, &mut self.i2);
                    self.i1.next()
                }
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            let len = self.len();
            (len, Some(len))
        }
    }
    impl<'a, T> ExactSizeIterator for DqIter<'a, T> {
        fn len(&self) -> usize {
            self.i1.len() + self.i2.len()
        }
    }

    pub enum VIter<'a, K, V> {
        Deque(DqIter<'a, V>),
        Tree(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for VIter<'a, K, V> {
        type Item = &'a V;
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                VIter::Tree(it) => it.next().map(|(_, v)| v),
                VIter::Deque(it) => it.next(),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            let n = match self {
                VIter::Tree(it) => it.len(),
                VIter::Deque(it) => it.len(),
            };
            (n, Some(n))
        }
    }

    pub enum Iter<'a, K, V> {
        Deque(DqIter<'a, (K, V)>),
        Tree(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Iter::Tree(it) => it.next(),
                Iter::Deque(it) => it.next().map(|(k, v)| (k, v)),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            let n = match self {
                Iter::Tree(it) => it.len(),
                Iter::Deque(it) => it.len(),
            };
            (n, Some(n))
        }
    }
}

pub mod VD {
    use super::*;
    pub use super::dmap_iter::Iter;
    pub enum DMap<K, V> { Tree(BTreeMap<K, V>), Deque(VecDeque<(K, V)>) }
    impl<K, V> DMap<K, V> {
        pub fn iter(&self) -> Iter<'_, K, V> {
            match self { DMap::Tree(m) => Iter::Tree(m.iter()), DMap::Deque(d) => Iter::Deque(super::dmap_iter::DqIter::new(d)) }
        }
    }
    impl<K: Serialize, V: Serialize> Serialize for DMap<K, V> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> { serializer.collect_seq(self.iter()) }
    }
}

pub mod VV {
    use super::*;
    pub use super::dmap_iter::VIter;
    /// Keyed values kept either ordered by key or in arrival order; serialized as a value sequence.
    pub enum DVals<K, V> { Tree(BTreeMap<K, V>), Deque(VecDeque<V>) }
    impl<K, V> DVals<K, V> {
        pub fn iter(&self) -> VIter<'_, K, V> {
            match self { DVals::Tree(m) => VIter::Tree(m.iter()), DVals::Deque(d) => VIter::Deque(super::dmap_iter::DqIter::new(d)) }
        }
    }
    impl<K: Serialize, V: Serialize> Serialize for DVals<K, V> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> { serializer.collect_seq(self.iter()) }
    }
}

/// Derived-struct payloads of N u64 words (slice elements / flatten values).
macro_rules! words {
    ($($n:ident { $($f:ident),* })*) => { $(
        #[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
        pub struct $n { $(pub $f: u64),* }
        impl Mk for $n { fn mk(x: u64) -> Self { let mut v = $n::default(); $(v.$f = x;)* v } }
    )* };
}
words! { W1 { w0 } }
words! { W2 { w0, w1 } }
words! { W3 { w0, w1, w2 } }
words! { W4 { w0, w1, w2, w3 } }
words! { W5 { w0, w1, w2, w3, w4 } }
words! { W6 { w0, w1, w2, w3, w4, w5 } }
words! { W7 { w0, w1, w2, w3, w4, w5, w6 } }
words! { W8 { w0, w1, w2, w3, w4, w5, w6, w7 } }
words! { W9 { w0, w1, w2, w3, w4, w5, w6, w7, w8 } }
words! { W10 { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9 } }
words! { W12 { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11 } }
words! { W13 { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12 } }
words! { W16 { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15 } }
words! { W20 { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15, w16, w17, w18, w19 } }
words! { W14x { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13 } }
words! { W15x { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14 } }
words! { W26x { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15, w16, w17, w18, w19, w20, w21, w22, w23, w24, w25 } }
words! { W27x { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15, w16, w17, w18, w19, w20, w21, w22, w23, w24, w25, w26 } }
words! { W34 { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15, w16, w17, w18, w19, w20, w21, w22, w23, w24, w25, w26, w27, w28, w29, w30, w31, w32, w33 } }

#[derive(Clone, Serialize)]
pub struct Named21Abcdefghijklmn(pub W7);
impl Mk for Named21Abcdefghijklmn { fn mk(x: u64) -> Self { Named21Abcdefghijklmn(W7::mk(x)) } }

#[derive(Serialize)]
pub struct FlIn<T> { pub f: T }
#[derive(Serialize)]
pub struct FlOut<T> { pub id: u64, #[serde(flatten)] pub inner: FlIn<T> }


#[derive(Clone, Serialize)]
pub enum Ev { A(u64), B { x: u64, y: String }, C, D(W3), E(String, u64), F { z: Vec<u64> } }

/// Two-entry map written with a known length.
pub struct Pair2<'a, T>(pub &'a str, pub &'a T);
impl<'a, T: Serialize> Serialize for Pair2<'a, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = serializer.serialize_map(Some(2))?;
        m.serialize_entry(self.0, self.1)?;
        m.serialize_entry("vv", self.1)?;
        m.end()
    }
}
/// Same, unknown length.
pub struct PairU<'a, T>(pub &'a str, pub &'a T);
impl<'a, T: Serialize> Serialize for PairU<'a, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry(self.0, self.1)?;
        m.serialize_entry("vv", self.1)?;
        m.end()
    }
}
#[inline(never)]
pub fn pair_case<T: Serialize>(k: &str, v: T) -> usize {
    drive(&Pair2(k, &v)) + drive(&PairU(k, &v)) + drive_nested(Pair2(k, &v))
}

#[inline(never)]
pub fn flat_case<T: Serialize>(v: T) -> usize {
    let o = FlOut { id: 7, inner: FlIn { f: v } };
    drive(&o) + drive_nested(o)
}

#[inline(never)]
pub fn dvals_case<K: Mk + Ord + Clone + Serialize, V: Mk + Clone + Serialize>(s: &str) -> usize {
    let mut a = BTreeMap::new();
    let mut d = VecDeque::new();
    for (i, b) in s.bytes().enumerate() {
        a.insert(K::mk(b as u64 + i as u64), V::mk(i as u64));
        d.push_back(V::mk(b as u64));
    }
    let t = VV::DVals::Tree(a);
    let q = VV::DVals::<K, V>::Deque(d);
    drive(&t) + drive(&q) + drive_nested(t) + drive_nested(q)
}

#[inline(never)]
pub fn dmap_flat<K: Mk + Ord + Clone + Serialize, V: Mk + Clone + Serialize>(s: &str) -> usize {
    let mut a = BTreeMap::new();
    let mut d = VecDeque::new();
    let mut a2 = BTreeMap::new();
    let mut d2 = VecDeque::new();
    for (i, b) in s.bytes().enumerate() {
        a.insert(K::mk(b as u64 + i as u64), V::mk(i as u64));
        d.push_back((K::mk(b as u64), V::mk(i as u64)));
        a2.insert(K::mk(b as u64 + i as u64), V::mk(i as u64));
        d2.push_back(V::mk(b as u64));
    }
    flat_case(VD::DMap::Tree(a)) + flat_case(VD::DMap::Deque(d)) + flat_case(VV::DVals::Tree(a2)) + flat_case(VV::DVals::<K, V>::Deque(d2))
}

// ---------------------------------------------------------------------------
// Writers and drivers.
// ---------------------------------------------------------------------------
pub struct FW(pub Vec<u8>);
impl std::io::Write for FW {
    #[inline(always)]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.write_all(buf)?;
        Ok(buf.len())
    }
    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.0.try_reserve(buf.len()).map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        self.0.extend_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

pub struct UnkSeq<'a, T>(pub &'a [T]);
impl<'a, T: Serialize> Serialize for UnkSeq<'a, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sq = serializer.serialize_seq(None)?;
        for e in self.0 {
            sq.serialize_element(e)?;
        }
        sq.end()
    }
}

#[derive(Serialize)]
pub struct Flat<T> { pub id: u64, #[serde(flatten)] pub inner: T }

#[inline(never)]
pub fn drive<T: Serialize>(v: &T) -> usize {
    let mut acc = 0;
    acc += rmp_serde::to_vec(v).map(|x| x.len()).unwrap_or(0);
    acc += rmp_serde::to_vec_named(v).map(|x| x.len()).unwrap_or(0);
    let mut se = rmp_serde::Serializer::new(Vec::new());
    let _ = v.serialize(&mut se);
    acc += se.into_inner().len();
    let mut se = rmp_serde::Serializer::new(FW(Vec::new()));
    let _ = v.serialize(&mut se);
    acc += se.into_inner().0.len();
    acc
}

#[inline(never)]
pub fn drive_nested<T: Serialize>(v: T) -> usize {
    let h = [Flat { id: 1, inner: { let mut m = BTreeMap::new(); m.insert(String::from("k"), v); m } }];
    drive(&UnkSeq(&h)) + drive(&h[0])
}

#[inline(never)]
pub fn dmap_case<K: Mk + Ord + Clone + Serialize, V: Mk + Clone + Serialize>(s: &str) -> usize {
    let mut a = BTreeMap::new();
    let mut d = VecDeque::new();
    for (i, b) in s.bytes().enumerate() {
        a.insert(K::mk(b as u64 + i as u64), V::mk(i as u64));
        d.push_back((K::mk(b as u64), V::mk(i as u64)));
    }
    let t = DMap::Tree(a);
    let q = DMap::Deque(d);
    drive(&t) + drive(&q) + drive_nested(t) + drive_nested(q)
}

#[inline(never)]
pub fn slice_case<T: Mk + Clone + Serialize>(s: &str) -> usize {
    let v: Vec<T> = s.bytes().map(|b| T::mk(b as u64)).collect();
    drive(&v) + drive(&UnkSeq(&v)) + drive_nested(v)
}


#[inline(never)]
pub fn vd_case<K: Mk + Ord + Clone + Serialize, V: Mk + Clone + Serialize>(s: &str) -> usize {
    let mut a = BTreeMap::new();
    let mut d = VecDeque::new();
    for (i, b) in s.bytes().enumerate() {
        a.insert(K::mk(b as u64 + i as u64), V::mk(i as u64));
        d.push_back((K::mk(b as u64), V::mk(i as u64)));
    }
    let t = VD::DMap::Tree(a);
    let q = VD::DMap::Deque(d);
    drive(&t) + drive(&q) + drive_nested(t) + drive_nested(q)
}

macro_rules! dm { ($acc:ident, $s:ident; $(($k:ty, $v:ty)),* $(,)?) => { $( $acc += vd_case::<$k, $v>($s); )* }; }
macro_rules! sl { ($acc:ident, $s:ident; $($t:ty),* $(,)?) => { $( $acc += slice_case::<$t>($s); )* }; }

pub mod pad00 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 1] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 3));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad01 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 2] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 4));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad02 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 3] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 5));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad03 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 4] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 6));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad04 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 5] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 7));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad05 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 6] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 8));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad06 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 7] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 9));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad07 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 8] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 10));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad08 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 9] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 11));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad09 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 10] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 12));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad10 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 11] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 13));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad11 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 12] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 14));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad12 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 13] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 15));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad13 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 14] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 16));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad14 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 15] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 17));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad15 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 16] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 18));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad16 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 17] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 19));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad17 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 18] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 20));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad18 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 19] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 21));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad19 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 20] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 22));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad20 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 21] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 23));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad21 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 22] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 24));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad22 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 23] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 25));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}
pub mod pad23 {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct P{ pub a: u64, pub b: String, pub c: Vec<u32>, pub d: Option<u64>, pub e: [u8; 24] }
    #[inline(never)]
    pub fn run(s: &str) -> usize {
        let mut p = P::default();
        p.b.push_str(s);
        p.c.extend(s.bytes().map(|b| b as u32 * 26));
        p.d = Some(s.len() as u64);
        rmp_serde::to_vec(&p).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec_named(&p).map(|v| v.len()).unwrap_or(0)
    }
}

pub fn exercise_all(_buf: &[u8], s: &str) -> usize {
    let mut acc = 0usize;
    acc += pad00::run(s);
    acc += pad01::run(s);
    acc += pad02::run(s);
    acc += pad03::run(s);
    acc += pad04::run(s);
    acc += pad05::run(s);
    acc += pad06::run(s);
    acc += pad07::run(s);
    acc += pad08::run(s);
    acc += pad09::run(s);
    acc += pad10::run(s);
    acc += pad11::run(s);
    acc += pad12::run(s);
    acc += pad13::run(s);
    acc += pad14::run(s);
    acc += pad15::run(s);
    acc += pad16::run(s);
    acc += pad17::run(s);
    acc += pad18::run(s);
    acc += pad19::run(s);
    acc += pad20::run(s);
    acc += pad21::run(s);
    acc += pad22::run(s);
    acc += pad23::run(s);
    dm!(acc, s;
        (Q<1>, Q<1>), (B<20>, ()), (B<20>, u8), (B<20>, H<1>), (Q<2>, Q<1>), (Q<1>, Q<2>),
        (B<20>, F<3>), (F<5>, F<3>), (Q<3>, Q<1>), (B<20>, Q<1>), (Q<1>, Q<3>), (Q<2>, Q<2>), (B<32>, u8),
        (Q<3>, Q<2>), (Q<1>, Q<4>), (Q<2>, Q<4>), (Q<3>, Q<3>), (Q<2>, Q<5>), (Q<3>, Q<4>),
        (Q<1>, Q<6>), (Q<4>, Q<4>), (Q<2>, Q<7>), (Q<3>, Q<6>), (Q<1>, Q<8>), (Q<3>, Q<9>), (Q<4>, Q<8>),
        (Q<1>, Q<11>), (Q<4>, Q<9>), (Q<3>, Q<11>), (Q<1>, Q<13>), (Q<1>, Q<14>), (Q<1>, Q<16>),
        (Q<1>, Q<25>), (Q<1>, Q<27>), (Q<30>, Q<8>),
    );
    dm!(acc, s; (B<20>, Q<4>));
    sl!(acc, s; Q<1>, Q<2>, Q<3>, Q<4>, Q<5>, Q<6>, Q<7>, Q<8>, Q<9>, Q<10>, Q<12>, Q<16>, Q<20>, Q<24>, Q<32>);
    acc += dvals_case::<Q<1>, W8>(s);
    acc += dvals_case::<Q<1>, W4>(s);
    acc += dvals_case::<Q<1>, W5>(s);
    acc += dvals_case::<Q<1>, W6>(s);
    acc += dvals_case::<Q<1>, W2>(s);
    sl!(acc, s; W2, W3, W4, W5, W7, W34, W1, W6, W8, W9, W10, W12, W13, W16, W20);
    acc += flat_case(W7::mk(1));
    acc += flat_case(W13::mk(1));
    acc += flat_case(1u64);
    acc += flat_case(Named21Abcdefghijklmn::mk(2));
    acc += flat_case(String::from(s));
    acc += flat_case(Some(3u64));
    acc += flat_case(vec![W3::mk(1)]);
    acc += dmap_flat::<Q<1>, Q<3>>(s);
    acc += dmap_flat::<Q<2>, Q<4>>(s);
    acc += dmap_flat::<Q<1>, Q<5>>(s);
    acc += dmap_flat::<B<20>, Q<4>>(s);
    dm!(acc, s;
        (u64, u64), (u64, i64), (u64, W2), (u64, W3), (u64, W4), (u64, W5), (u64, W6), (u64, W8), (u64, W9),
        (u64, W12), (u64, W13), (u64, W14x), (u64, W15x), (u64, W26x), (u64, W27x),
        (String, u64), (String, W1), (String, W2), (String, W3), (String, W4), (String, W6), (String, W8),
        ([u8; 20], W4), ([u8; 20], u64), ([u8; 20], W1), ([u8; 20], u8), ([u8; 20], bool),
    );
    acc += pair_case(s, Ev::C);
    acc += pair_case(s, W7::mk(3));
    acc += pair_case(s, 5u64);
    acc += flat_case(Ev::A(1));
    black_box(acc)
}
