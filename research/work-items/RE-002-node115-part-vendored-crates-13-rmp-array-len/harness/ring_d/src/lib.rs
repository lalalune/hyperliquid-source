#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Pair-map shapes written by one direct named-field writer, so that the pair encoder
//! has a single caller and is inlined into both arms of collect_seq.
use hl_node115_l1seq_lib::*;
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
    #[inline(never)]
    pub fn mix(x: u64) -> usize {
        let v = Mix { d: x, ..Mix::default() };
        let mut n = rmp_serde::to_vec_named(&v).map(|v| v.len()).unwrap_or(0) + rmp_serde::to_vec(&v).map(|v| v.len()).unwrap_or(0);
        let mut w = W2(Default::default()); let _ = rmp_serde::encode::write(&mut w, &v); n += w.0.len();
        let mut w = W2(Default::default()); let _ = rmp_serde::encode::write_named(&mut w, &v); n += w.0.len();
        let mut w = hl_node115_l1seq_lib::FW(Vec::new()); let _ = rmp_serde::encode::write_named(&mut w, &v); n += w.0.len();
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
#[derive(Serialize)]
pub struct VFl2 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64 }
impl Mk for VFl2 { fn mk(x: u64) -> Self { VFl2 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64 } } }
#[derive(Serialize)]
pub struct VFl3 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64 }
impl Mk for VFl3 { fn mk(x: u64) -> Self { VFl3 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64 } } }
#[derive(Serialize)]
pub struct VFl4 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64 }
impl Mk for VFl4 { fn mk(x: u64) -> Self { VFl4 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64 } } }
#[derive(Serialize)]
pub struct VFl5 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64 }
impl Mk for VFl5 { fn mk(x: u64) -> Self { VFl5 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64 } } }
#[derive(Serialize)]
pub struct VFl6 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64 }
impl Mk for VFl6 { fn mk(x: u64) -> Self { VFl6 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64 } } }
#[derive(Serialize)]
pub struct VFl7 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64 }
impl Mk for VFl7 { fn mk(x: u64) -> Self { VFl7 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64 } } }
#[derive(Serialize)]
pub struct VFl8 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64 }
impl Mk for VFl8 { fn mk(x: u64) -> Self { VFl8 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64 } } }
#[derive(Serialize)]
pub struct VFl9 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64 }
impl Mk for VFl9 { fn mk(x: u64) -> Self { VFl9 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64 } } }
#[derive(Serialize)]
pub struct VFl10 { pub w0: u32, pub w1: u32, pub w2: u32 }
impl Mk for VFl10 { fn mk(x: u64) -> Self { VFl10 { w0: x as u32, w1: x as u32, w2: x as u32 } } }
#[derive(Serialize)]
pub struct VFl11 { pub w0: u64 }
impl Mk for VFl11 { fn mk(x: u64) -> Self { VFl11 { w0: x as u64 } } }
#[derive(Serialize)]
pub struct VFl12 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64 }
impl Mk for VFl12 { fn mk(x: u64) -> Self { VFl12 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64 } } }
#[derive(Serialize)]
pub struct VFl13 { pub w0: u8 }
impl Mk for VFl13 { fn mk(x: u64) -> Self { VFl13 { w0: x as u8 } } }
#[derive(Serialize)]
pub struct VFl14 { pub w0: u8 }
impl Mk for VFl14 { fn mk(x: u64) -> Self { VFl14 { w0: x as u8 } } }
#[derive(Serialize)]
pub struct VFl15 { pub w0: u64, pub w1: u64 }
impl Mk for VFl15 { fn mk(x: u64) -> Self { VFl15 { w0: x as u64, w1: x as u64 } } }
#[derive(Serialize)]
pub struct VFl16 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64 }
impl Mk for VFl16 { fn mk(x: u64) -> Self { VFl16 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64 } } }
#[derive(Serialize)]
pub struct VFl17 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64 }
impl Mk for VFl17 { fn mk(x: u64) -> Self { VFl17 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64 } } }
#[derive(Serialize)]
pub struct VFl18 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64 }
impl Mk for VFl18 { fn mk(x: u64) -> Self { VFl18 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64 } } }
#[derive(Serialize)]
pub struct VFl19 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64 }
impl Mk for VFl19 { fn mk(x: u64) -> Self { VFl19 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64 } } }
#[derive(Serialize)]
pub struct VFl20 { pub w0: u64 }
impl Mk for VFl20 { fn mk(x: u64) -> Self { VFl20 { w0: x as u64 } } }
#[inline(never)]
pub fn run(s: &str) -> usize {
    let mut n = other::run(s.len() as u64) + other::mix(s.len() as u64) + duo::<Ka>(3) + own::<Kc>(3) + duo::<K20>(3) + duo::<K32>(3) + duo::<K64>(3);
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
    n += case_fl::<K8h, VFl2>(s);
    n += case_fl::<K8h, VFl3>(s);
    n += case_fl::<K8h, VFl4>(s);
    n += case_fl::<K16h, VFl5>(s);
    n += case_fl::<K20, VFl6>(s);
    n += case_fl::<K32, VFl7>(s);
    n += case_fl::<K8h, VFl8>(s);
    n += case_fl::<K16h, VFl9>(s);
    n += case_fl::<K20, VFl10>(s);
    n += case_fl::<K8h, VFl11>(s);
    n += case_fl::<K20, VFl12>(s);
    n += case_fl::<K20, VFl13>(s);
    n += case_fl::<K32, VFl14>(s);
    n += case_fl::<u64, VFl15>(s);
    n += case_fl::<u64, VFl16>(s);
    n += case_fl::<u64, VFl17>(s);
    n += case_fl::<u64, VFl18>(s);
    n += case_fl::<u64, VFl19>(s);
    n += case_fl::<u64, VFl20>(s);
    std::hint::black_box(n)
}
