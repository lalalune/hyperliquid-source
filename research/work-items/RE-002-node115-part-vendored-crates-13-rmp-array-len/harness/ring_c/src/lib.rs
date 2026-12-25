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
pub struct VFl0 { pub w0: u64 }
impl Mk for VFl0 { fn mk(x: u64) -> Self { VFl0 { w0: x as u64 } } }
#[derive(Serialize)]
pub struct VFl1 { pub w0: u64, pub w1: u64 }
impl Mk for VFl1 { fn mk(x: u64) -> Self { VFl1 { w0: x as u64, w1: x as u64 } } }
#[derive(Serialize)]
pub struct VFl2 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64 }
impl Mk for VFl2 { fn mk(x: u64) -> Self { VFl2 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64 } } }
#[derive(Serialize)]
pub struct VFl3 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64 }
impl Mk for VFl3 { fn mk(x: u64) -> Self { VFl3 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64 } } }
#[derive(Serialize)]
pub struct VFl4 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64 }
impl Mk for VFl4 { fn mk(x: u64) -> Self { VFl4 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64 } } }
#[derive(Serialize)]
pub struct VFl5 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64, pub w7: u64, pub w8: u64, pub w9: u64, pub w10: u64, pub w11: u64, pub w12: u64, pub w13: u64 }
impl Mk for VFl5 { fn mk(x: u64) -> Self { VFl5 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64, w7: x as u64, w8: x as u64, w9: x as u64, w10: x as u64, w11: x as u64, w12: x as u64, w13: x as u64 } } }
#[derive(Serialize)]
pub struct VFl6 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64 }
impl Mk for VFl6 { fn mk(x: u64) -> Self { VFl6 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64 } } }
#[derive(Serialize)]
pub struct VFl7 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64 }
impl Mk for VFl7 { fn mk(x: u64) -> Self { VFl7 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64 } } }
#[derive(Serialize)]
pub struct VFl8 { pub w0: u64, pub w1: u64, pub w2: u64, pub w3: u64, pub w4: u64, pub w5: u64, pub w6: u64 }
impl Mk for VFl8 { fn mk(x: u64) -> Self { VFl8 { w0: x as u64, w1: x as u64, w2: x as u64, w3: x as u64, w4: x as u64, w5: x as u64, w6: x as u64 } } }

/// Vec::reserve on several element layouts, so that rustc keeps the layout arguments of
/// RawVecInner::reserve::do_reserve_and_handle instead of specializing it for bytes.
#[inline(never)]
pub fn layouts(n: usize) -> usize {
    let mut a: Vec<u64> = Vec::new();
    a.reserve(n);
    let mut b: Vec<u32> = Vec::new();
    b.reserve(n);
    let mut c: Vec<u16> = Vec::new();
    c.reserve(n);
    let mut d: Vec<[u8; 3]> = Vec::new();
    d.reserve(n);
    a.capacity() + b.capacity() + c.capacity() + d.capacity()
}
#[inline(never)]
pub fn run(s: &str) -> usize {
    let n0 = layouts(s.len());
    let mut n = other::run(s.len() as u64) + other::mix(s.len() as u64) + duo::<Ka>(3) + own::<Kc>(3) + duo::<K20>(3) + duo::<K32>(3) + duo::<K64>(3);
    n += case_vn::<K20, VVn0>(s);
    n += case_vn::<u64, VVn1>(s);
    n += case_vn::<Kc, VVn2>(s);
    n += case_vn::<K20, VVn3>(s);
    n += case_vn::<K32, VVn4>(s);
    n += case_vn::<u64, VVn5>(s);
    n += case_vn::<Kc, VVn6>(s);
    n += case_vn::<K64, VVn7>(s);
    n += case_vt::<K20, VVt0>(s);
    n += case_vt::<u64, VVt1>(s);
    n += case_vt::<Kc, VVt2>(s);
    n += case_vt::<K20, VVt3>(s);
    n += case_vt::<K32, VVt4>(s);
    n += case_vt::<u64, VVt5>(s);
    n += case_vt::<Kc, VVt6>(s);
    n += case_vt::<K64, VVt7>(s);
    n += case_fl::<K8h, VFl0>(s);
    n += case_fl::<K8h, VFl1>(s);
    n += case_fl::<K8h, VFl2>(s);
    n += case_fl::<K8h, VFl3>(s);
    n += case_fl::<K8h, VFl4>(s);
    n += case_fl::<K8h, VFl5>(s);
    n += case_fl::<K16h, VFl6>(s);
    n += case_fl::<K16h, VFl7>(s);
    n += case_fl::<K16h, VFl8>(s);
    n += case_fl::<K20, S12>(s);
    n += case_fl::<K8h, S12>(s);
    n += case_fl::<K32, S12>(s);
    n += case_fl::<K8h, u64>(s);
    n += case_fl::<K20, u64>(s);
    n += case_fl::<K32, u64>(s);
    n += case_fl::<K8h, K8h>(s);
    n += case_fl::<K20, K8h>(s);
    n += case_fl::<K8h, S8>(s);
    n += case_fl::<K20, S8>(s);
    n += case_fl::<K20, S1>(s);
    n += case_fl::<K32, S1>(s);
    n += case_fl::<K8h, S1>(s);
    n += case_fl::<K20, u8>(s);
    n += case_fl::<K32, u8>(s);
    n += case_fl::<K32, S72>(s);
    n += case_fl::<K20, S72>(s);
    n += case_fl::<K8h, S72>(s);
    n += case_fl::<K16h, S16>(s);
    n += case_fl::<K20, S16>(s);
    std::hint::black_box(n + n0)
}
