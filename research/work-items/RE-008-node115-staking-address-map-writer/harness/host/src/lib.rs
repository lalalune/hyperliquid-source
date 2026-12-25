#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Host for the MessagePack writer of a map from an integer to a set of 20-byte addresses, and
//! for the set writer it calls (`maps3::sets`). Everything else is scaffolding. It keeps library
//! functions shared and sizes the library modules, so that rustc puts them in the codegen units
//! the match needs. None of it is a claim about the node's types.
use address_set_lib::*;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

#[derive(Serialize)]
pub struct Holder<T> { pub id: u64, pub m: T }
#[derive(Serialize)]
pub struct Flt<T> { pub id: u64, #[serde(flatten)] pub m: Holder<T> }

fn maps<K: Mk + Ord, V: Mk>(s: &str) -> [ring_map::RingMap<K, V>; 2] {
    let mut a = BTreeMap::new();
    let mut d = VecDeque::new();
    for (i, b) in s.bytes().enumerate() {
        a.insert(K::mk(b as u64 + i as u64), V::mk(i as u64));
        d.push_back((K::mk(b as u64), V::mk(i as u64)));
    }
    [ring_map::RingMap::Large(a), ring_map::RingMap::Small(d)]
}
#[inline(never)]
fn vn<T: Serialize>(v: &T) -> usize { rmp_serde::to_vec_named(v).map(|x| x.len()).unwrap_or(0) }
#[inline(never)]
fn vt<T: Serialize>(v: &T) -> usize { rmp_serde::to_vec(v).map(|x| x.len()).unwrap_or(0) }

/// Unknown-length map users outside the root module, so the compound constructor is shared.
pub mod other {
    use serde::{Serialize, Serializer, ser::SerializeMap};
    pub struct Unk(pub u64);
    impl Serialize for Unk {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut m = s.serialize_map(None)?;
            if self.0 > 3 { m.serialize_entry("k", &self.0)?; }
            m.end()
        }
    }
    #[derive(Serialize, Default)]
    pub struct Mix { a: u8, b: u16, c: u32, d: u64, e: i8, f: i16, g: i32, h: i64, i: f32, j: f64, k: bool, l: char, m: String, n: Option<u64>, o: Vec<u8>, p: Vec<u32>, q: (), r: std::collections::BTreeMap<u32, String>, s: Vec<String> }
    pub struct W2(pub std::collections::VecDeque<u8>);
    impl std::io::Write for W2 {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> { self.0.extend(b); Ok(b.len()) }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    /// Unknown-length maps through a borrowed and an owned buffer.
    #[inline(never)]
    pub fn unk(x: u64) -> usize {
        let mut a = rmp_serde::Serializer::new(Vec::new());
        let _ = Unk(x).serialize(&mut a);
        let mut w = address_set_lib::FW(Vec::new());
        let _ = rmp_serde::encode::write(&mut w, &Unk(x + 1));
        a.into_inner().len() + w.0.len()
    }
    #[inline(never)]
    pub fn set(x: u64) -> usize {
        let v: std::collections::BTreeSet<super::K20> = (0..x).map(|i| super::K20([i as u8; 20])).collect();
        let mut w = address_set_lib::FW(Vec::new());
        let _ = rmp_serde::encode::write(&mut w, &v);
        w.0.len()
    }
    #[inline(never)]
    pub fn mix(x: u64) -> usize {
        let v = Mix { d: x, ..Mix::default() };
        let mut n = rmp_serde::to_vec_named(&v).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec(&v).map(|v| v.len()).unwrap_or(0);
        // owned buffer, plain
        let mut o = rmp_serde::Serializer::new(Vec::new()); let _ = v.serialize(&mut o); n += o.into_inner().len();
        let mut w = W2(Default::default()); let _ = rmp_serde::encode::write(&mut w, &v); n += w.0.len();
        let mut w = W2(Default::default()); let _ = rmp_serde::encode::write_named(&mut w, &v); n += w.0.len();
        let mut w = address_set_lib::FW(Vec::new()); let _ = rmp_serde::encode::write_named(&mut w, &v); n += w.0.len();
        let mut w = std::io::BufWriter::new(Vec::new()); let _ = rmp_serde::encode::write_named(&mut w, &v); n += w.buffer().len();
        n
    }
    #[inline(never)]
    pub fn run(x: u64) -> usize {
        rmp_serde::to_vec_named(&Unk(x)).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec(&Unk(x + 1)).map(|v| v.len()).unwrap_or(0)
    }
}

/// Maps from an integer to an address set, written through a borrowed writer.
pub mod maps3 {
    use address_set_lib::{FW, ring_map::RingMap};
    use std::collections::BTreeSet;
    type Set = BTreeSet<super::K20>;
    fn mk(i: u64) -> Set { (0..i).map(|j| super::K20([j as u8; 20])).collect() }
    #[inline(never)]
    pub fn sets(x: u64) -> usize {
        let maps: [RingMap<u64, Set>; 2] = [RingMap::Large((0..x).map(|i| (i, mk(i))).collect()), RingMap::Small((0..x).map(|i| (i, mk(i))).collect())];
        let mut n = 0;
        for m in &maps {
            let mut w = FW(Vec::new());
            let _ = rmp_serde::encode::write(&mut w, m);
            n += w.0.len();
        }
        n
    }
    #[inline(never)]
    fn other<V: serde::Serialize>(x: u64, f: fn(u64) -> V) -> usize {
        let maps: [RingMap<u64, V>; 2] = [RingMap::Large((0..x).map(|i| (i, f(i))).collect()), RingMap::Small((0..x).map(|i| (i, f(i))).collect())];
        let mut n = 0;
        for m in &maps {
            let mut w = FW(Vec::new());
            let _ = rmp_serde::encode::write(&mut w, m);
            n += w.0.len();
        }
        n
    }
    #[inline(never)]
    pub fn users(x: u64) -> usize {
        other(x, |i| super::K20([i as u8; 20])) + other(x, |i| i as u32) + other(x, |i| i as u8)
    }
}
macro_rules! ballast { ($m:ident: $($f:ident $n:literal),*) => {
    /// Plain functions that only add size, so rustc merges the library units around them as needed.
    pub mod $m {
        $(#[inline(never)]
        pub fn $f(x: u64, v: &mut Vec<u64>) {
            v[0] = v[1].wrapping_mul(x) ^ $n;
            v[1] = v[2].wrapping_mul(x) ^ $n;
            v[2] = v[3].wrapping_mul(x) ^ $n;
            v[3] = v[4].wrapping_mul(x) ^ $n;
            v[4] = v[5].wrapping_mul(x) ^ $n;
            v[5] = v[6].wrapping_mul(x) ^ $n;
            v[6] = v[7].wrapping_mul(x) ^ $n;
            v[7] = v[8].wrapping_mul(x) ^ $n;
            v[8] = v[9].wrapping_mul(x) ^ $n;
            v[9] = v[10].wrapping_mul(x) ^ $n;
            v[10] = v[11].wrapping_mul(x) ^ $n;
            v[11] = v[12].wrapping_mul(x) ^ $n;
        })*
        pub fn all(x: u64, v: &mut Vec<u64>) { $($f(x, v);)* }
    }
} }
ballast! { ball0: f0 0, f1 1, f2 2, f3 3, f4 4 }
ballast! { ball1: f0 0, f1 1, f2 2, f3 3, f4 4, f5 5, f6 6, f7 7, f8 8, f9 9, f10 10, f11 11, f12 12, f13 13, f14 14, f15 15, f16 16, f17 17, f18 18, f19 19, f20 20, f21 21, f22 22, f23 23, f24 24, f25 25, f26 26, f27 27, f28 28, f29 29, f30 30, f31 31, f32 32, f33 33, f34 34, f35 35, f36 36, f37 37, f38 38, f39 39 }
ballast! { ball2: f0 0, f1 1, f2 2, f3 3, f4 4, f5 5, f6 6, f7 7, f8 8, f9 9, f10 10, f11 11, f12 12, f13 13, f14 14, f15 15, f16 16, f17 17, f18 18, f19 19, f20 20, f21 21, f22 22, f23 23, f24 24, f25 25, f26 26, f27 27, f28 28, f29 29, f30 30, f31 31 }
ballast! { ball3: f0 0, f1 1, f2 2, f3 3, f4 4, f5 5, f6 6, f7 7, f8 8, f9 9, f10 10, f11 11, f12 12, f13 13, f14 14, f15 15, f16 16, f17 17, f18 18, f19 19, f20 20, f21 21, f22 22, f23 23, f24 24, f25 25, f26 26, f27 27, f28 28, f29 29, f30 30, f31 31, f32 32, f33 33, f34 34, f35 35, f36 36, f37 37, f38 38, f39 39, f40 40, f41 41, f42 42, f43 43, f44 44, f45 45, f46 46, f47 47, f48 48, f49 49, f50 50, f51 51, f52 52, f53 53, f54 54, f55 55, f56 56, f57 57, f58 58, f59 59 }
macro_rules! hexkey { ($($n:ident $len:literal),*) => { $(
    /// Fixed-size key written as one hexadecimal string.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct $n(pub [u8; $len]);
    impl Mk for $n { fn mk(x: u64) -> Self { $n([x as u8; $len]) } }
    impl Serialize for $n {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut b = [0u8; 2 + 2 * $len];
            b[0] = 48; b[1] = 120;
            for (i, x) in self.0.iter().enumerate() {
                b[2 + 2 * i] = DIGITS[(x >> 4) as usize];
                b[3 + 2 * i] = DIGITS[(x & 15) as usize];
            }
            s.serialize_str(std::str::from_utf8(&b).unwrap_or_default())
        }
    }
)* } }
const DIGITS: &[u8; 16] = b"0123456789abcdef";
hexkey! { K32 32, K64 64 }
macro_rules! rawkey { ($($n:ident $len:literal),*) => { $(
    /// Byte-array key written by the published impl-serde helper, as primitive-types does.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct $n(pub [u8; $len]);
    impl Mk for $n { fn mk(x: u64) -> Self { $n([x as u8; $len]) } }
    impl Serialize for $n {
        #[inline]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut b = [0u8; 2 + 2 * $len];
            impl_serde::serialize::serialize_raw(&mut b, &self.0, s)
        }
    }
)* } }
rawkey! { K20 20, K8h 8, K16h 16 }
macro_rules! u64key { ($($n:ident),*) => { $(
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
    pub struct $n(pub u64);
    impl Mk for $n { fn mk(x: u64) -> Self { $n(x) } }
)* } }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct K16(pub u64, pub u64);
impl Mk for K16 { fn mk(x: u64) -> Self { K16(x, x) } }
u64key! { Ka, Kc }
macro_rules! shared { ($($n:ident { $($f:ident: $t:ty),* }),*) => { $(
    /// Value type used by several maps, so its element encoder is shared.
    #[derive(Clone, Copy, Serialize)]
    pub struct $n { $(pub $f: $t),* }
    impl Mk for $n { fn mk(x: u64) -> Self { $n { $($f: x as $t),* } } }
)* } }
shared! { S12 { a: u32, b: u32, c: u32 }, S72 { a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64, i: u64 }, S8 { a: u32, b: u32 }, S1 { a: u8 }, S16 { a: u64, b: u64 } }
/// Two keys written by a hand-written pair encoder outside the container module.
pub struct Duo<K>(pub K, pub K);
impl<K: Serialize> Serialize for Duo<K> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut t = s.serialize_tuple(2)?;
        t.serialize_element(&self.0)?;
        t.serialize_element(&self.1)?;
        t.end()
    }
}
#[inline(never)]
fn duo<K: Mk + Serialize>(x: u64) -> usize {
    let v = [Duo(K::mk(x), K::mk(x + 1)), Duo(K::mk(x + 2), K::mk(x + 3))];
    fl(&v)
}
/// Pair written only through serializers that own their buffer.
#[inline(never)]
fn own<K: Mk + Serialize>(x: u64) -> usize {
    let (p, q) = (K::mk(x), K::mk(x + 1));
    let v = [Duo(&p, &q), Duo(&q, &p)];
    let mut a = rmp_serde::Serializer::new(Vec::new());
    let _ = v.serialize(&mut a);
    let mut b = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    let _ = v.serialize(&mut b);
    a.into_inner().len() + b.into_inner().len()
}
/// Same value below a flattened parent: reaches the buffered writer too.
#[inline(never)]
fn fl<T: Serialize>(v: &T) -> usize {
    let f = Flt { id: 1, m: Holder { id: 2, m: v } };
    vn(&f) + vt(&f)
}
/// Ordinary containers of many element sizes, one module of the standard library each.
pub mod lists {
    use std::collections::BTreeMap;
    #[inline(never)] fn grow<const N: usize>(x: u64) -> usize { let mut v: Vec<[u8; N]> = Vec::new(); for i in 0..x { v.push([i as u8; N]); } v.iter().map(|a| a[N - 1] as usize).sum() }
    #[inline(never)] fn owned<const N: usize>(x: u64) -> usize { let mut v: Vec<Vec<[u8; N]>> = Vec::new(); for i in 0..x { v.push(vec![[i as u8; N]; x as usize]); } v.retain(|a| a.len() > 2); let t: Vec<Vec<[u8; N]>> = v.drain(1..).collect(); v.len() + t.len() }
    #[inline(never)] fn tree<const N: usize>(x: u64) -> usize { let mut m: BTreeMap<[u8; N], u64> = BTreeMap::new(); for i in 0..x { m.insert([i as u8; N], i); } m.remove(&[1; N]); m.iter().map(|(a, b)| a[N - 1] as usize + *b as usize).sum() }
    pub fn all(x: u64) -> usize { 0 + grow::<1>(x) + grow::<2>(x) + grow::<3>(x) + grow::<4>(x) + grow::<5>(x) + grow::<6>(x) + grow::<7>(x) + grow::<8>(x) + grow::<9>(x) + grow::<10>(x) + grow::<11>(x) + grow::<12>(x) + grow::<13>(x) + grow::<14>(x) + grow::<15>(x) + grow::<16>(x) + grow::<17>(x) + grow::<18>(x) + grow::<19>(x) + grow::<20>(x) + grow::<21>(x) + grow::<22>(x) + grow::<23>(x) + grow::<24>(x) + grow::<25>(x) + grow::<26>(x) + grow::<27>(x) + grow::<28>(x) + grow::<29>(x) + grow::<30>(x) + grow::<31>(x) + grow::<32>(x) + grow::<33>(x) + grow::<34>(x) + grow::<35>(x) + grow::<36>(x) + grow::<37>(x) + grow::<38>(x) + grow::<39>(x) + grow::<40>(x) + grow::<41>(x) + grow::<42>(x) + grow::<43>(x) + grow::<44>(x) + grow::<45>(x) + grow::<46>(x) + grow::<47>(x) + grow::<48>(x) + grow::<49>(x) + grow::<50>(x) }
}
#[inline(never)]
pub fn run(s: &str) -> usize {
    ball3::all(s.len() as u64, &mut vec![1; 64]);
    ball2::all(s.len() as u64, &mut vec![1; 64]);
    ball1::all(s.len() as u64, &mut vec![1; 64]);
    ball0::all(s.len() as u64, &mut vec![1; 64]);
    let mut n = other::run(s.len() as u64) + other::mix(s.len() as u64) + lists::all(s.len() as u64) + other::set(s.len() as u64) + maps3::sets(s.len() as u64) + maps3::users(s.len() as u64) + duo::<Ka>(3) + own::<Kc>(3) + duo::<K20>(3) + duo::<K32>(3) + duo::<K64>(3);
    std::hint::black_box(n)
}
