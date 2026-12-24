#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Host for two MessagePack writers of a set of 20-byte addresses (`other::set`).
//! Everything else is scaffolding. It keeps library functions shared and sizes the library
//! modules, so that rustc puts them in the codegen units the match needs. None of it is a
//! claim about the node's types.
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
fn fw<T: Serialize>(v: &T) -> usize {
    let mut w = FW(Vec::new());
    let mut se = rmp_serde::Serializer::new(&mut w).with_struct_map();
    let _ = v.serialize(&mut se);
    w.0.len()
}
#[inline(never)]
fn fwt<T: Serialize>(v: &T) -> usize {
    let mut w = FW(Vec::new());
    let mut se = rmp_serde::Serializer::new(&mut w);
    let _ = v.serialize(&mut se);
    w.0.len()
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
        let mut a = rmp_serde::Serializer::new(Vec::new());
        let _ = v.serialize(&mut a);
        let mut w = address_set_lib::FW(Vec::new());
        let _ = rmp_serde::encode::write(&mut w, &v);
        a.into_inner().len() + w.0.len()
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
#[inline(never)]
fn case_vn<K: Mk + Ord + Serialize, V: Mk + Serialize>(s: &str) -> usize {
    let mut n = 0;
    for m in maps::<K, V>(s) { n += vn(&Holder { id: 1, m }); }
    n
}
#[inline(never)]
fn case_vt<K: Mk + Ord + Serialize, V: Mk + Serialize>(s: &str) -> usize {
    let mut n = 0;
    for m in maps::<K, V>(s) { n += vt(&Holder { id: 1, m }); }
    n
}
#[inline(never)]
fn case_fl<K: Mk + Ord + Serialize, V: Mk + Serialize>(s: &str) -> usize {
    let mut n = 0;
    for m in maps::<K, V>(s) { let h = Holder { id: 1, m }; n += vn(&h) + vt(&h) + fl(&h); }
    n
}
/// Ordinary containers of many element sizes, one module of the standard library each.
pub mod lists {
    use std::collections::BTreeMap;
    #[inline(never)] fn grow<const N: usize>(x: u64) -> usize { let mut v: Vec<[u8; N]> = Vec::new(); for i in 0..x { v.push([i as u8; N]); } v.iter().map(|a| a[N - 1] as usize).sum() }
    #[inline(never)] fn owned<const N: usize>(x: u64) -> usize { let mut v: Vec<Vec<[u8; N]>> = Vec::new(); for i in 0..x { v.push(vec![[i as u8; N]; x as usize]); } v.retain(|a| a.len() > 2); let t: Vec<Vec<[u8; N]>> = v.drain(1..).collect(); v.len() + t.len() }
    #[inline(never)] fn tree<const N: usize>(x: u64) -> usize { let mut m: BTreeMap<[u8; N], u64> = BTreeMap::new(); for i in 0..x { m.insert([i as u8; N], i); } m.remove(&[1; N]); m.iter().map(|(a, b)| a[N - 1] as usize + *b as usize).sum() }
    pub fn all(x: u64) -> usize { 0 + grow::<1>(x) + grow::<2>(x) + grow::<3>(x) + grow::<4>(x) + grow::<5>(x) + grow::<6>(x) + grow::<7>(x) + grow::<8>(x) + grow::<9>(x) + grow::<10>(x) + grow::<11>(x) + grow::<12>(x) + grow::<13>(x) + grow::<14>(x) + grow::<15>(x) + grow::<16>(x) + grow::<17>(x) + grow::<18>(x) + grow::<19>(x) + grow::<20>(x) + grow::<21>(x) + grow::<22>(x) + grow::<23>(x) + grow::<24>(x) + grow::<25>(x) + grow::<26>(x) + grow::<27>(x) + grow::<28>(x) + grow::<29>(x) + grow::<30>(x) + grow::<31>(x) + grow::<32>(x) + grow::<33>(x) + grow::<34>(x) + grow::<35>(x) + grow::<36>(x) + grow::<37>(x) + grow::<38>(x) + grow::<39>(x) + grow::<40>(x) + grow::<41>(x) + grow::<42>(x) + grow::<43>(x) + grow::<44>(x) + grow::<45>(x) + grow::<46>(x) + grow::<47>(x) + grow::<48>(x) + grow::<49>(x) + grow::<50>(x) + grow::<51>(x) + grow::<52>(x) + grow::<53>(x) + grow::<54>(x) + grow::<55>(x) + grow::<56>(x) + grow::<57>(x) + grow::<58>(x) + grow::<59>(x) + grow::<60>(x) + grow::<61>(x) + grow::<62>(x) + grow::<63>(x) + grow::<64>(x) + grow::<65>(x) + grow::<66>(x) + grow::<67>(x) + grow::<68>(x) + grow::<69>(x) + grow::<70>(x) + grow::<71>(x) + grow::<72>(x) + grow::<73>(x) + grow::<74>(x) + grow::<75>(x) + grow::<76>(x) + grow::<77>(x) + grow::<78>(x) + grow::<79>(x) + grow::<80>(x) + grow::<81>(x) + grow::<82>(x) + grow::<83>(x) + grow::<84>(x) + grow::<85>(x) + grow::<86>(x) + grow::<87>(x) + grow::<88>(x) + grow::<89>(x) + grow::<90>(x) + grow::<91>(x) + grow::<92>(x) + grow::<93>(x) + grow::<94>(x) + grow::<95>(x) + grow::<96>(x) + grow::<97>(x) + grow::<98>(x) + grow::<99>(x) + grow::<100>(x) + grow::<101>(x) + grow::<102>(x) + grow::<103>(x) + grow::<104>(x) + grow::<105>(x) + grow::<106>(x) + grow::<107>(x) + grow::<108>(x) + grow::<109>(x) + grow::<110>(x) + grow::<111>(x) + grow::<112>(x) + grow::<113>(x) + grow::<114>(x) + grow::<115>(x) + grow::<116>(x) + grow::<117>(x) + grow::<118>(x) + grow::<119>(x) + grow::<120>(x) + grow::<121>(x) + grow::<122>(x) + grow::<123>(x) + grow::<124>(x) + grow::<125>(x) + grow::<126>(x) + grow::<127>(x) + grow::<128>(x) + grow::<129>(x) + grow::<130>(x) + grow::<131>(x) + grow::<132>(x) + grow::<133>(x) + grow::<134>(x) + grow::<135>(x) + grow::<136>(x) + grow::<137>(x) + grow::<138>(x) + grow::<139>(x) + grow::<140>(x) + grow::<141>(x) + grow::<142>(x) + grow::<143>(x) + grow::<144>(x) + grow::<145>(x) + grow::<146>(x) + grow::<147>(x) + grow::<148>(x) + grow::<149>(x) + grow::<150>(x) + grow::<151>(x) + grow::<152>(x) + grow::<153>(x) + grow::<154>(x) + grow::<155>(x) + grow::<156>(x) + grow::<157>(x) + grow::<158>(x) + grow::<159>(x) + grow::<160>(x) + owned::<1>(x) + owned::<2>(x) + owned::<3>(x) + owned::<4>(x) + owned::<5>(x) + owned::<6>(x) + owned::<7>(x) + owned::<8>(x) + owned::<9>(x) + owned::<10>(x) + owned::<11>(x) + owned::<12>(x) + owned::<13>(x) + owned::<14>(x) + owned::<15>(x) + owned::<16>(x) + owned::<17>(x) + owned::<18>(x) + owned::<19>(x) + owned::<20>(x) + owned::<21>(x) + owned::<22>(x) + owned::<23>(x) + owned::<24>(x) + owned::<25>(x) + owned::<26>(x) + owned::<27>(x) + owned::<28>(x) + owned::<29>(x) + owned::<30>(x) + owned::<31>(x) + owned::<32>(x) + owned::<33>(x) + owned::<34>(x) + owned::<35>(x) + owned::<36>(x) + owned::<37>(x) + owned::<38>(x) + owned::<39>(x) + owned::<40>(x) + owned::<41>(x) + owned::<42>(x) + owned::<43>(x) + owned::<44>(x) + owned::<45>(x) + owned::<46>(x) + owned::<47>(x) + owned::<48>(x) + owned::<49>(x) + owned::<50>(x) + owned::<51>(x) + owned::<52>(x) + owned::<53>(x) + owned::<54>(x) + owned::<55>(x) + owned::<56>(x) + owned::<57>(x) + owned::<58>(x) + owned::<59>(x) + owned::<60>(x) + owned::<61>(x) + owned::<62>(x) + owned::<63>(x) + owned::<64>(x) + owned::<65>(x) + owned::<66>(x) + owned::<67>(x) + owned::<68>(x) + owned::<69>(x) + owned::<70>(x) + owned::<71>(x) + owned::<72>(x) + owned::<73>(x) + owned::<74>(x) + owned::<75>(x) + owned::<76>(x) + owned::<77>(x) + owned::<78>(x) + owned::<79>(x) + owned::<80>(x) }
}
#[derive(Serialize)]
pub struct VVn0 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64 }
impl Mk for VVn0 { fn mk(x: u64) -> Self { VVn0 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64 } } }
#[derive(Serialize)]
pub struct VVn1 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64 }
impl Mk for VVn1 { fn mk(x: u64) -> Self { VVn1 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64 } } }
#[derive(Serialize)]
pub struct VVn2 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64 }
impl Mk for VVn2 { fn mk(x: u64) -> Self { VVn2 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64 } } }
#[derive(Serialize)]
pub struct VVn3 { pub w0: u32, pub w1: u32, pub w2: u32, pub w3: u32, pub w4: u32, pub w5: u32, pub w6: u32, pub w7: u32, pub w8: u32 }
impl Mk for VVn3 { fn mk(x: u64) -> Self { VVn3 { w0: x as u32, w1: x as u32, w2: x as u32, w3: x as u32, w4: x as u32, w5: x as u32, w6: x as u32, w7: x as u32, w8: x as u32 } } }
#[derive(Serialize)]
pub struct VVn4 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64 }
impl Mk for VVn4 { fn mk(x: u64) -> Self { VVn4 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64 } } }
#[derive(Serialize)]
pub struct VVn5 { pub w0: u64, pub w1: u64 }
impl Mk for VVn5 { fn mk(x: u64) -> Self { VVn5 { w0: x as u64, w1: x as u64 } } }
#[derive(Serialize)]
pub struct VVn6 { pub w0: u64, pub w1: u64 }
impl Mk for VVn6 { fn mk(x: u64) -> Self { VVn6 { w0: x as u64, w1: x as u64 } } }
#[derive(Serialize)]
pub struct VVn7 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64 }
impl Mk for VVn7 { fn mk(x: u64) -> Self { VVn7 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64 } } }
#[derive(Serialize)]
pub struct VVn8 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64 }
impl Mk for VVn8 { fn mk(x: u64) -> Self { VVn8 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64 } } }
#[derive(Serialize)]
pub struct VVn9 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64, pub w14: u64, pub w15: u64, pub w16: u64, pub w17: u64, pub w18: u64, pub w19: u64 }
impl Mk for VVn9 { fn mk(x: u64) -> Self { VVn9 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64, w14: x as u64, w15: x as u64, w16: x as u64, w17: x as u64, w18: x as u64, w19: x as u64 } } }
#[derive(Serialize)]
pub struct VVn10 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64, pub w14: u64, pub w15: u64, pub w16: u64, pub w17: u64, pub w18: u64, pub w19: u64 }
impl Mk for VVn10 { fn mk(x: u64) -> Self { VVn10 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64, w14: x as u64, w15: x as u64, w16: x as u64, w17: x as u64, w18: x as u64, w19: x as u64 } } }
#[derive(Serialize)]
pub struct VVn11 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64 }
impl Mk for VVn11 { fn mk(x: u64) -> Self { VVn11 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64 } } }
#[derive(Serialize)]
pub struct VVn12 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64 }
impl Mk for VVn12 { fn mk(x: u64) -> Self { VVn12 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64 } } }
#[derive(Serialize)]
pub struct VVn13 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64, pub w14: u64, pub w15: u64, pub w16: u64, pub w17: u64, pub w18: u64, pub w19: u64, pub w20: u64, pub w21: u64 }
impl Mk for VVn13 { fn mk(x: u64) -> Self { VVn13 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64, w14: x as u64, w15: x as u64, w16: x as u64, w17: x as u64, w18: x as u64, w19: x as u64, w20: x as u64, w21: x as u64 } } }
#[derive(Serialize)]
pub struct VVn14 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64, pub w14: u64, pub w15: u64, pub w16: u64, pub w17: u64, pub w18: u64, pub w19: u64, pub w20: u64, pub w21: u64 }
impl Mk for VVn14 { fn mk(x: u64) -> Self { VVn14 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64, w14: x as u64, w15: x as u64, w16: x as u64, w17: x as u64, w18: x as u64, w19: x as u64, w20: x as u64, w21: x as u64 } } }
#[derive(Serialize)]
pub struct VVn15 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64 }
impl Mk for VVn15 { fn mk(x: u64) -> Self { VVn15 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64 } } }
#[derive(Serialize)]
pub struct VVn16 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64 }
impl Mk for VVn16 { fn mk(x: u64) -> Self { VVn16 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64 } } }
#[derive(Serialize)]
pub struct VVn17 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64 }
impl Mk for VVn17 { fn mk(x: u64) -> Self { VVn17 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64 } } }
#[derive(Serialize)]
pub struct VVn18 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64 }
impl Mk for VVn18 { fn mk(x: u64) -> Self { VVn18 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64 } } }
#[derive(Serialize)]
pub struct VVn19 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64, pub w14: u64, pub w15: u64, pub w16: u64, pub w17: u64, pub w18: u64, pub w19: u64, pub w20: u64, pub w21: u64, pub w22: u64 }
impl Mk for VVn19 { fn mk(x: u64) -> Self { VVn19 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64, w14: x as u64, w15: x as u64, w16: x as u64, w17: x as u64, w18: x as u64, w19: x as u64, w20: x as u64, w21: x as u64, w22: x as u64 } } }
#[derive(Serialize)]
pub struct VVn20 { pub w0: u64, pub w1: u64, pub w2: u64 }
impl Mk for VVn20 { fn mk(x: u64) -> Self { VVn20 { w0: x as u64, w1: x as u64, w2: x as u64 } } }
#[derive(Serialize)]
pub struct VVn21 { pub w0: u32, pub w1: u32, pub w2: u32, pub w3: u32, pub w4: u32, pub w5: u32, pub w6: u32 }
impl Mk for VVn21 { fn mk(x: u64) -> Self { VVn21 { w0: x as u32, w1: x as u32, w2: x as u32, w3: x as u32, w4: x as u32, w5: x as u32, w6: x as u32 } } }
#[derive(Serialize)]
pub struct VVn22 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64 }
impl Mk for VVn22 { fn mk(x: u64) -> Self { VVn22 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64 } } }
#[derive(Serialize)]
pub struct VVn23 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64 }
impl Mk for VVn23 { fn mk(x: u64) -> Self { VVn23 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64 } } }
#[derive(Serialize)]
pub struct VVn24 { pub w0: u64, pub w1: u64 }
impl Mk for VVn24 { fn mk(x: u64) -> Self { VVn24 { w0: x as u64, w1: x as u64 } } }
#[derive(Serialize)]
pub struct VVn25 { pub w0: u64, pub w1: u64, pub w2: u64 }
impl Mk for VVn25 { fn mk(x: u64) -> Self { VVn25 { w0: x as u64, w1: x as u64, w2: x as u64 } } }
#[derive(Serialize)]
pub struct VVn26 { pub w0: u64, pub w1: u64, pub w2: u64 }
impl Mk for VVn26 { fn mk(x: u64) -> Self { VVn26 { w0: x as u64, w1: x as u64, w2: x as u64 } } }
#[derive(Serialize)]
pub struct VVn27 { pub w0: u8, pub w1: u8, pub w2: u8, pub w3: u8, pub w4: u8, pub w5: u8, pub w6: u8, pub w7: u8, pub w8: u8, pub w9: u8, pub w10: u8, pub w11: u8, pub w12: u8, pub w13: u8, pub w14: u8, pub w15: u8, pub w16: u8, pub w17: u8, pub w18: u8, pub w19: u8, pub w20: u8 }
impl Mk for VVn27 { fn mk(x: u64) -> Self { VVn27 { w0: x as u8, w1: x as u8, w2: x as u8, w3: x as u8, w4: x as u8, w5: x as u8, w6: x as u8, w7: x as u8, w8: x as u8, w9: x as u8, w10: x as u8, w11: x as u8, w12: x as u8, w13: x as u8, w14: x as u8, w15: x as u8, w16: x as u8, w17: x as u8, w18: x as u8, w19: x as u8, w20: x as u8 } } }
#[derive(Serialize)]
pub struct VVn28 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64 }
impl Mk for VVn28 { fn mk(x: u64) -> Self { VVn28 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64 } } }
#[derive(Serialize)]
pub struct VVt0 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64 }
impl Mk for VVt0 { fn mk(x: u64) -> Self { VVt0 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64 } } }
#[derive(Serialize)]
pub struct VVt1 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64 }
impl Mk for VVt1 { fn mk(x: u64) -> Self { VVt1 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64 } } }
#[derive(Serialize)]
pub struct VVt2 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64 }
impl Mk for VVt2 { fn mk(x: u64) -> Self { VVt2 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64 } } }
#[derive(Serialize)]
pub struct VVt3 { pub w0: u32, pub w1: u32, pub w2: u32, pub w3: u32, pub w4: u32, pub w5: u32, pub w6: u32, pub w7: u32, pub w8: u32 }
impl Mk for VVt3 { fn mk(x: u64) -> Self { VVt3 { w0: x as u32, w1: x as u32, w2: x as u32, w3: x as u32, w4: x as u32, w5: x as u32, w6: x as u32, w7: x as u32, w8: x as u32 } } }
#[derive(Serialize)]
pub struct VVt4 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64 }
impl Mk for VVt4 { fn mk(x: u64) -> Self { VVt4 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64 } } }
#[derive(Serialize)]
pub struct VVt5 { pub w0: u64, pub w1: u64 }
impl Mk for VVt5 { fn mk(x: u64) -> Self { VVt5 { w0: x as u64, w1: x as u64 } } }
#[derive(Serialize)]
pub struct VVt6 { pub w0: u64, pub w1: u64 }
impl Mk for VVt6 { fn mk(x: u64) -> Self { VVt6 { w0: x as u64, w1: x as u64 } } }
#[derive(Serialize)]
pub struct VVt7 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64 }
impl Mk for VVt7 { fn mk(x: u64) -> Self { VVt7 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64 } } }
#[derive(Serialize)]
pub struct VVt8 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64 }
impl Mk for VVt8 { fn mk(x: u64) -> Self { VVt8 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64 } } }
#[derive(Serialize)]
pub struct VVt9 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64, pub w14: u64, pub w15: u64, pub w16: u64, pub w17: u64, pub w18: u64, pub w19: u64 }
impl Mk for VVt9 { fn mk(x: u64) -> Self { VVt9 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64, w14: x as u64, w15: x as u64, w16: x as u64, w17: x as u64, w18: x as u64, w19: x as u64 } } }
#[derive(Serialize)]
pub struct VVt10 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64, pub w14: u64, pub w15: u64, pub w16: u64, pub w17: u64, pub w18: u64, pub w19: u64 }
impl Mk for VVt10 { fn mk(x: u64) -> Self { VVt10 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64, w14: x as u64, w15: x as u64, w16: x as u64, w17: x as u64, w18: x as u64, w19: x as u64 } } }
#[derive(Serialize)]
pub struct VVt11 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64 }
impl Mk for VVt11 { fn mk(x: u64) -> Self { VVt11 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64 } } }
#[derive(Serialize)]
pub struct VVt12 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64 }
impl Mk for VVt12 { fn mk(x: u64) -> Self { VVt12 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64 } } }
#[derive(Serialize)]
pub struct VVt13 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64, pub w14: u64, pub w15: u64, pub w16: u64, pub w17: u64, pub w18: u64, pub w19: u64, pub w20: u64, pub w21: u64 }
impl Mk for VVt13 { fn mk(x: u64) -> Self { VVt13 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64, w14: x as u64, w15: x as u64, w16: x as u64, w17: x as u64, w18: x as u64, w19: x as u64, w20: x as u64, w21: x as u64 } } }
#[derive(Serialize)]
pub struct VVt14 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64, pub w14: u64, pub w15: u64, pub w16: u64, pub w17: u64, pub w18: u64, pub w19: u64, pub w20: u64, pub w21: u64 }
impl Mk for VVt14 { fn mk(x: u64) -> Self { VVt14 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64, w14: x as u64, w15: x as u64, w16: x as u64, w17: x as u64, w18: x as u64, w19: x as u64, w20: x as u64, w21: x as u64 } } }
#[derive(Serialize)]
pub struct VVt15 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64 }
impl Mk for VVt15 { fn mk(x: u64) -> Self { VVt15 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64 } } }
#[derive(Serialize)]
pub struct VVt16 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64 }
impl Mk for VVt16 { fn mk(x: u64) -> Self { VVt16 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64 } } }
#[derive(Serialize)]
pub struct VVt17 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64 }
impl Mk for VVt17 { fn mk(x: u64) -> Self { VVt17 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64 } } }
#[derive(Serialize)]
pub struct VVt18 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64 }
impl Mk for VVt18 { fn mk(x: u64) -> Self { VVt18 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64 } } }
#[derive(Serialize)]
pub struct VVt19 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64, pub w14: u64, pub w15: u64, pub w16: u64, pub w17: u64, pub w18: u64, pub w19: u64, pub w20: u64, pub w21: u64, pub w22: u64 }
impl Mk for VVt19 { fn mk(x: u64) -> Self { VVt19 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64, w14: x as u64, w15: x as u64, w16: x as u64, w17: x as u64, w18: x as u64, w19: x as u64, w20: x as u64, w21: x as u64, w22: x as u64 } } }
#[derive(Serialize)]
pub struct VVt20 { pub w0: u64, pub w1: u64, pub w2: u64 }
impl Mk for VVt20 { fn mk(x: u64) -> Self { VVt20 { w0: x as u64, w1: x as u64, w2: x as u64 } } }
#[derive(Serialize)]
pub struct VVt21 { pub w0: u32, pub w1: u32, pub w2: u32, pub w3: u32, pub w4: u32, pub w5: u32, pub w6: u32 }
impl Mk for VVt21 { fn mk(x: u64) -> Self { VVt21 { w0: x as u32, w1: x as u32, w2: x as u32, w3: x as u32, w4: x as u32, w5: x as u32, w6: x as u32 } } }
#[derive(Serialize)]
pub struct VVt22 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64 }
impl Mk for VVt22 { fn mk(x: u64) -> Self { VVt22 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64 } } }
#[derive(Serialize)]
pub struct VVt23 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64 }
impl Mk for VVt23 { fn mk(x: u64) -> Self { VVt23 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64 } } }
#[derive(Serialize)]
pub struct VVt24 { pub w0: u64, pub w1: u64 }
impl Mk for VVt24 { fn mk(x: u64) -> Self { VVt24 { w0: x as u64, w1: x as u64 } } }
#[derive(Serialize)]
pub struct VVt25 { pub w0: u64, pub w1: u64, pub w2: u64 }
impl Mk for VVt25 { fn mk(x: u64) -> Self { VVt25 { w0: x as u64, w1: x as u64, w2: x as u64 } } }
#[derive(Serialize)]
pub struct VVt26 { pub w0: u64, pub w1: u64, pub w2: u64 }
impl Mk for VVt26 { fn mk(x: u64) -> Self { VVt26 { w0: x as u64, w1: x as u64, w2: x as u64 } } }
#[derive(Serialize)]
pub struct VVt27 { pub w0: u8, pub w1: u8, pub w2: u8, pub w3: u8, pub w4: u8, pub w5: u8, pub w6: u8, pub w7: u8, pub w8: u8, pub w9: u8, pub w10: u8, pub w11: u8, pub w12: u8, pub w13: u8, pub w14: u8, pub w15: u8, pub w16: u8, pub w17: u8, pub w18: u8, pub w19: u8, pub w20: u8 }
impl Mk for VVt27 { fn mk(x: u64) -> Self { VVt27 { w0: x as u8, w1: x as u8, w2: x as u8, w3: x as u8, w4: x as u8, w5: x as u8, w6: x as u8, w7: x as u8, w8: x as u8, w9: x as u8, w10: x as u8, w11: x as u8, w12: x as u8, w13: x as u8, w14: x as u8, w15: x as u8, w16: x as u8, w17: x as u8, w18: x as u8, w19: x as u8, w20: x as u8 } } }
#[derive(Serialize)]
pub struct VVt28 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64 }
impl Mk for VVt28 { fn mk(x: u64) -> Self { VVt28 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64 } } }
#[derive(Serialize)]
pub struct VFl0 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64 }
impl Mk for VFl0 { fn mk(x: u64) -> Self { VFl0 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64 } } }
#[derive(Serialize)]
pub struct VFl1 { pub w0: u64, pub w1: u64 }
impl Mk for VFl1 { fn mk(x: u64) -> Self { VFl1 { w0: x as u64, w1: x as u64 } } }
#[inline(never)]
pub fn run(s: &str) -> usize {
    let mut n = other::run(s.len() as u64) + other::mix(s.len() as u64) + lists::all(s.len() as u64) + other::set(s.len() as u64) + other::unk(s.len() as u64) + duo::<Ka>(3) + own::<Kc>(3) + duo::<K20>(3) + duo::<K32>(3) + duo::<K64>(3);
    n += case_vn::<K20, VVn0>(s);
    n += case_vn::<u64, VVn1>(s);
    n += case_vn::<Kc, VVn2>(s);
    n += case_vn::<K20, VVn3>(s);
    n += case_vn::<K32, VVn4>(s);
    n += case_vn::<u64, VVn5>(s);
    n += case_vn::<Kc, VVn6>(s);
    n += case_vn::<K64, VVn7>(s);
    n += case_vn::<K20, VVn8>(s);
    n += case_vn::<u64, VVn9>(s);
    n += case_vn::<Kc, VVn10>(s);
    n += case_vn::<u64, VVn11>(s);
    n += case_vn::<Kc, VVn12>(s);
    n += case_vn::<u64, VVn13>(s);
    n += case_vn::<Kc, VVn14>(s);
    n += case_vn::<K20, VVn15>(s);
    n += case_vn::<K64, VVn16>(s);
    n += case_vn::<u64, VVn17>(s);
    n += case_vn::<Kc, VVn18>(s);
    n += case_vn::<K20, VVn19>(s);
    n += case_vn::<K20, VVn20>(s);
    n += case_vn::<K20, VVn21>(s);
    n += case_vn::<u64, VVn22>(s);
    n += case_vn::<Kc, VVn23>(s);
    n += case_vn::<K20, VVn24>(s);
    n += case_vn::<u64, VVn25>(s);
    n += case_vn::<Kc, VVn26>(s);
    n += case_vn::<K20, VVn27>(s);
    n += case_vn::<K20, VVn28>(s);
    n += case_vt::<K20, VVt0>(s);
    n += case_vt::<u64, VVt1>(s);
    n += case_vt::<Kc, VVt2>(s);
    n += case_vt::<K20, VVt3>(s);
    n += case_vt::<K32, VVt4>(s);
    n += case_vt::<u64, VVt5>(s);
    n += case_vt::<Kc, VVt6>(s);
    n += case_vt::<K64, VVt7>(s);
    n += case_vt::<K20, VVt8>(s);
    n += case_vt::<u64, VVt9>(s);
    n += case_vt::<Kc, VVt10>(s);
    n += case_vt::<u64, VVt11>(s);
    n += case_vt::<Kc, VVt12>(s);
    n += case_vt::<u64, VVt13>(s);
    n += case_vt::<Kc, VVt14>(s);
    n += case_vt::<K20, VVt15>(s);
    n += case_vt::<K64, VVt16>(s);
    n += case_vt::<u64, VVt17>(s);
    n += case_vt::<Kc, VVt18>(s);
    n += case_vt::<K20, VVt19>(s);
    n += case_vt::<K20, VVt20>(s);
    n += case_vt::<K20, VVt21>(s);
    n += case_vt::<u64, VVt22>(s);
    n += case_vt::<Kc, VVt23>(s);
    n += case_vt::<K20, VVt24>(s);
    n += case_vt::<u64, VVt25>(s);
    n += case_vt::<Kc, VVt26>(s);
    n += case_vt::<K20, VVt27>(s);
    n += case_vt::<K20, VVt28>(s);
    n += case_fl::<K16h, VFl0>(s);
    n += case_fl::<K8h, VFl1>(s);
    std::hint::black_box(n)
}
