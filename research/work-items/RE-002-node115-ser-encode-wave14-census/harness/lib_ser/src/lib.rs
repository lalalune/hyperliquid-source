#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use serde::ser::{SerializeMap, SerializeSeq, SerializeStruct, SerializeTuple, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::BufWriter;
use std::num::NonZeroU32;

// Natural non-inlined Serialize + Deserialize structs (no #[inline(never)] so T::serialize is LOCAL `e8`!)
macro_rules! def_natural_ser_type {
    ($name:ident, $($f:ident : $ty:ty),+ $(,)?) => {
        #[derive(Deserialize)]
        pub struct $name { $(pub $f: $ty),+ }
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut st = serializer.serialize_struct(stringify!($name), 8)?;
                $(
                    st.serialize_field(stringify!($f), &self.$f)?;
                )+
                st.serialize_field("k1", &core::hint::black_box(1u64))?;
                st.serialize_field("k2", &core::hint::black_box(2u64))?;
                st.serialize_field("k3", &core::hint::black_box("abc"))?;
                st.serialize_field("k4", &core::hint::black_box(true))?;
                st.end()
            }
        }
    };
}

def_natural_ser_type!(NS1, a: u64, b: u64);
def_natural_ser_type!(NS2, a: String, b: u64, c: bool);
def_natural_ser_type!(NS3, a: String, b: Vec<u8>, c: u64, d: Option<u64>);
def_natural_ser_type!(NS4, a: u128, b: String, c: Vec<u64>, d: BTreeMap<String, u64>);
def_natural_ser_type!(NS5, a: [u64; 4], b: [u8; 20], c: NonZeroU32, d: Option<String>);
def_natural_ser_type!(NS6, a: String, b: String, c: Vec<u8>, d: u64, e: u64, f: bool);

// Natural non-inlined key type (serializes as string/u64 without inlining into Compound::serialize_key)
#[derive(Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Deserialize)]
pub struct NatKey(pub String);
impl Serialize for NatKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut h: u64 = self.0.len() as u64;
        for b in self.0.as_bytes() {
            h = h.wrapping_mul(31).wrapping_add(*b as u64);
        }
        if core::hint::black_box(h) == 0x1234_5678_9abc_def0 {
            return serializer.serialize_str("special");
        }
        serializer.serialize_str(&self.0)
    }
}

#[derive(Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Deserialize)]
pub struct NatU64Key(pub u64);
impl Serialize for NatU64Key {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut h = self.0;
        for i in 0..4u64 {
            h = h.rotate_left(7) ^ i;
        }
        if core::hint::black_box(h) == 0x1234_5678_9abc_def0 {
            return serializer.serialize_u64(0);
        }
        serializer.serialize_u64(self.0)
    }
}

// Rich #[serde(tag / content / untagged / flatten)] types to exercise z_vendor/serde/src/private/de.rs
#[derive(Serialize, Deserialize)] pub struct PCopy1 { pub a: u64, pub b: u64 }
#[derive(Serialize, Deserialize)] pub struct PCopy3 { pub a: u64, pub b: u64, pub c: u64, pub d: u64 }
#[derive(Serialize, Deserialize)] pub struct PDrop2 { pub a: String, pub b: Vec<u8> }
#[derive(Serialize, Deserialize)] pub struct PDrop4 { pub a: String, pub b: Vec<u8>, pub c: Option<String>, pub d: u64 }
#[derive(Serialize, Deserialize)] pub struct PDrop6 {
    pub f0: String, pub f1: Vec<u8>, pub f2: u64, pub f3: bool, pub f4: Option<String>, pub f5: BTreeMap<String, u64>,
}
#[derive(Serialize, Deserialize)] pub struct PFlat1 { pub id: u64, #[serde(flatten)] pub inner: PDrop2 }
#[derive(Serialize, Deserialize)] pub struct PFlat2 { pub id: String, #[serde(flatten)] pub inner: PDrop4 }
#[derive(Serialize, Deserialize)] pub struct PFlat3 { pub id: u64, #[serde(flatten)] pub inner: PCopy3 }
#[derive(Serialize, Deserialize)] pub struct PFlatMap { pub id: u64, #[serde(flatten)] pub extra: BTreeMap<String, u64> }
#[derive(Serialize, Deserialize)] pub struct PSkip {
    pub a: u64,
    #[serde(skip_serializing_if = "Option::is_none")] pub b: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pub c: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")] pub d: Option<PDrop2>,
}

#[derive(Serialize, Deserialize)] #[serde(tag = "type")]
pub enum ETag1 {
    A { x: u64, y: u64 },
    B { s: String, v: Vec<u8> },
    C { m: BTreeMap<String, u64>, flag: bool },
    D,
}
#[derive(Serialize, Deserialize)] #[serde(tag = "kind")]
pub enum ETag2 {
    V0(PDrop2),
    V1(PDrop4),
    V2(PCopy3),
    V3(PDrop6),
}
#[derive(Serialize, Deserialize)] #[serde(tag = "t", content = "c")]
pub enum EAdj1 {
    A(u64),
    B(String),
    C(Vec<u8>),
    D(PDrop2),
    E(PDrop4),
    F(PCopy3),
    G { x: u64, y: String },
    H,
}
#[derive(Serialize, Deserialize)] #[serde(untagged)]
pub enum EUnt1 { A(PDrop2), B(PCopy3), C(String), D(u64) }
#[derive(Serialize, Deserialize)] #[serde(untagged)]
pub enum EUnt2 { A(PDrop4), B(PDrop6), C(Vec<PDrop2>), D(BTreeMap<String, u64>) }
#[derive(Serialize, Deserialize)] #[serde(untagged)]
pub enum EUnt3 { A(ETag1), B(EAdj1), C(PFlat1) }
#[derive(Serialize, Deserialize)]
pub struct SRawBox { pub raw: Box<RawValue>, pub tag: String }

// Unknown-len seq/map wrappers -> hits rmp_serde::encode::ExtSeqSerializer (encode.rs:525) & serde_json Compound
struct UnkSeq<'a, T>(&'a [T]);
impl<'a, T: Serialize> Serialize for UnkSeq<'a, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_seq(None)?;
        for item in self.0 {
            s.serialize_element(item)?;
        }
        s.end()
    }
}

struct UnkMap<'a, K, V>(&'a [(K, V)]);
impl<'a, K: Serialize, V: Serialize> Serialize for UnkMap<'a, K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(None)?;
        for (k, v) in self.0 {
            m.serialize_key(k)?;
            m.serialize_value(v)?;
        }
        m.end()
    }
}

// Exercise OWNED `Vec<u8>` writer (exact `serde_json::to_vec` / `to_string` / `to_vec_pretty` /
// `rmp_serde::to_vec` / `to_vec_named` W=Vec<u8> ABI!) from TWO distinct call sites!
#[inline(never)]
fn ser_owned_vec_a<K: Serialize, V: Serialize>(k: &K, v: &V) {
    // 1. serde_json::Serializer<Vec<u8>, CompactFormatter>
    let mut ser_c = serde_json::Serializer::new(Vec::<u8>::new());
    if let Ok(mut m) = ser_c.serialize_map(None) {
        let _ = core::hint::black_box(m.serialize_key(k));
        let _ = core::hint::black_box(m.serialize_value(v));
        let _ = core::hint::black_box(m.serialize_entry(k, v));
        let _ = core::hint::black_box(SerializeMap::end(m));
    }
    let _ = core::hint::black_box(ser_c.into_inner());

    let mut ser_cs = serde_json::Serializer::new(Vec::<u8>::new());
    if let Ok(mut st) = ser_cs.serialize_struct("S", 2) {
        let _ = core::hint::black_box(st.serialize_field("a", v));
        let _ = core::hint::black_box(st.serialize_field("b", k));
        let _ = core::hint::black_box(SerializeStruct::end(st));
    }
    let _ = core::hint::black_box(ser_cs.into_inner());

    let mut ser_cq = serde_json::Serializer::new(Vec::<u8>::new());
    if let Ok(mut sq) = ser_cq.serialize_seq(None) {
        let _ = core::hint::black_box(SerializeSeq::serialize_element(&mut sq, v));
        let _ = core::hint::black_box(SerializeSeq::serialize_element(&mut sq, k));
        let _ = core::hint::black_box(SerializeSeq::end(sq));
    }
    let _ = core::hint::black_box(ser_cq.into_inner());

    // 2. serde_json::Serializer<Vec<u8>, PrettyFormatter>
    let mut ser_p = serde_json::Serializer::pretty(Vec::<u8>::new());
    if let Ok(mut m) = ser_p.serialize_map(None) {
        let _ = core::hint::black_box(m.serialize_key(k));
        let _ = core::hint::black_box(m.serialize_value(v));
        let _ = core::hint::black_box(m.serialize_entry(k, v));
        let _ = core::hint::black_box(SerializeMap::end(m));
    }
    let _ = core::hint::black_box(ser_p.into_inner());

    let mut ser_ps = serde_json::Serializer::pretty(Vec::<u8>::new());
    if let Ok(mut st) = ser_ps.serialize_struct("S", 2) {
        let _ = core::hint::black_box(st.serialize_field("a", v));
        let _ = core::hint::black_box(st.serialize_field("b", k));
        let _ = core::hint::black_box(SerializeStruct::end(st));
    }
    let _ = core::hint::black_box(ser_ps.into_inner());

    let mut ser_pq = serde_json::Serializer::pretty(Vec::<u8>::new());
    if let Ok(mut sq) = ser_pq.serialize_seq(None) {
        let _ = core::hint::black_box(SerializeSeq::serialize_element(&mut sq, v));
        let _ = core::hint::black_box(SerializeSeq::serialize_element(&mut sq, k));
        let _ = core::hint::black_box(SerializeSeq::end(sq));
    }
    let _ = core::hint::black_box(ser_pq.into_inner());

    // 3. rmp_serde::Serializer<&mut Vec<u8>> (StructVecConfig + StructMapConfig)
    let mut rb = Vec::<u8>::new();
    let mut rs_v = rmp_serde::Serializer::new(&mut rb);
    if let Ok(mut sq) = rs_v.serialize_seq(None) {
        let _ = core::hint::black_box(sq.serialize_element(v));
        let _ = core::hint::black_box(sq.serialize_element(k));
        let _ = core::hint::black_box(SerializeSeq::end(sq));
    }
    let mut rs_m = rmp_serde::Serializer::new(&mut rb).with_struct_map();
    if let Ok(mut st) = rs_m.serialize_struct("S", 2) {
        let _ = core::hint::black_box(st.serialize_field("a", v));
        let _ = core::hint::black_box(st.serialize_field("b", k));
        let _ = core::hint::black_box(SerializeStruct::end(st));
    }
    let mut rs_mp = rmp_serde::Serializer::new(&mut rb);
    if let Ok(mut mp) = rs_mp.serialize_map(None) {
        let _ = core::hint::black_box(mp.serialize_key(k));
        let _ = core::hint::black_box(mp.serialize_value(v));
        let _ = core::hint::black_box(SerializeMap::end(mp));
    }
    let mut rs_t = rmp_serde::Serializer::new(&mut rb);
    if let Ok(mut tp) = rs_t.serialize_tuple(2) {
        let _ = core::hint::black_box(tp.serialize_element(k));
        let _ = core::hint::black_box(tp.serialize_element(v));
        let _ = core::hint::black_box(SerializeTuple::end(tp));
    }
    let _ = core::hint::black_box(rb);
}

#[inline(never)]
fn ser_owned_vec_b<K: Serialize, V: Serialize>(k: &K, v: &V) {
    // Second call site prevents single-caller inlining of Compound / ExtSeqSerializer methods
    ser_owned_vec_a(k, v);
    let sl = core::slice::from_ref(v);
    let _ = core::hint::black_box(serde_json::to_vec(v));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(v));
    let _ = core::hint::black_box(serde_json::to_string(v));
    let _ = core::hint::black_box(serde_json::to_string_pretty(v));
    let _ = core::hint::black_box(serde_json::to_vec(sl));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(sl));
    let _ = core::hint::black_box(serde_json::to_vec(&UnkSeq(sl)));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(&UnkSeq(sl)));
    let _ = core::hint::black_box(rmp_serde::to_vec(v));
    let _ = core::hint::black_box(rmp_serde::to_vec_named(v));
    let _ = core::hint::black_box(rmp_serde::to_vec(sl));
    let _ = core::hint::black_box(rmp_serde::to_vec_named(sl));
    let _ = core::hint::black_box(rmp_serde::to_vec(&UnkSeq(sl)));
    let _ = core::hint::black_box(rmp_serde::to_vec_named(&UnkSeq(sl)));
}

#[inline(never)]
fn de_tagged_twice<T: for<'de> Deserialize<'de>>(buf: &[u8], s: &str) {
    let _ = core::hint::black_box(serde_json::from_slice::<T>(buf));
    let _ = core::hint::black_box(serde_json::from_str::<T>(s));
    let _ = core::hint::black_box(serde_json::from_reader::<_, T>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<T>(buf));
    let _ = core::hint::black_box(rmp_serde::from_read::<_, T>(buf));
}

#[inline(never)]
fn ex_bufwriter<T: Serialize>(v: &T, f: File) {
    let mut bw = BufWriter::new(f);
    let _ = core::hint::black_box(serde_json::to_writer(&mut bw, v));
    let _ = core::hint::black_box(serde_json::to_writer_pretty(&mut bw, v));
    let _ = core::hint::black_box(rmp_serde::encode::write(&mut bw, v));
    let _ = core::hint::black_box(rmp_serde::encode::write_named(&mut bw, v));
}

#[inline(never)]
pub fn exercise_all(buf: &[u8], s: &str) {
    let nk = NatKey(String::new());
    let nuk = NatU64Key(0);
    let ks = String::new();
    let ku = 0u64;

    let ns1 = NS1 { a: 0, b: 0 };
    let ns2 = NS2 { a: String::new(), b: 0, c: false };
    let ns3 = NS3 { a: String::new(), b: Vec::new(), c: 0, d: None };
    let ns4 = NS4 { a: 0, b: String::new(), c: Vec::new(), d: BTreeMap::new() };
    let ns5 = NS5 { a: [0; 4], b: [0; 20], c: NonZeroU32::new(1).unwrap(), d: None };
    let ns6 = NS6 { a: String::new(), b: String::new(), c: Vec::new(), d: 0, e: 0, f: false };

    ser_owned_vec_b(&nk, &ns1);
    ser_owned_vec_b(&nk, &ns2);
    ser_owned_vec_b(&nk, &ns3);
    ser_owned_vec_b(&nk, &ns4);
    ser_owned_vec_b(&nk, &ns5);
    ser_owned_vec_b(&nk, &ns6);
    ser_owned_vec_b(&nuk, &ns1);
    ser_owned_vec_b(&nuk, &ns3);
    ser_owned_vec_b(&ks, &ns1);
    ser_owned_vec_b(&ks, &ns2);
    ser_owned_vec_b(&ks, &ns3);
    ser_owned_vec_b(&ks, &ns4);
    ser_owned_vec_b(&ku, &ns2);
    ser_owned_vec_b(&ks, &0u64);
    ser_owned_vec_b(&ks, &0i64);
    ser_owned_vec_b(&ks, &0.0f64);
    ser_owned_vec_b(&ks, &false);
    ser_owned_vec_b(&ks, &String::new());
    ser_owned_vec_b(&ks, &Vec::<u8>::new());
    ser_owned_vec_b(&ks, &Vec::<u64>::new());
    ser_owned_vec_b(&ks, &Vec::<NS2>::new());
    ser_owned_vec_b(&ks, &BTreeMap::<NatKey, NS2>::new());
    ser_owned_vec_b(&ks, &HashMap::<NatKey, NS3>::new());
    ser_owned_vec_b(&ks, &BTreeSet::<NatKey>::new());
    ser_owned_vec_b(&ks, &HashSet::<NatKey>::new());
    ser_owned_vec_b(&ks, &VecDeque::<NS2>::new());
    ser_owned_vec_b(&ks, &Option::<NS2>::None);
    ser_owned_vec_b(&ks, &Option::<u64>::None);

    // Real collections & serde attributes (tag / content / untagged / flatten / skip_serializing_if)
    let p1 = PCopy1 { a: 0, b: 0 };
    let p3 = PCopy3 { a: 0, b: 0, c: 0, d: 0 };
    let d2 = PDrop2 { a: String::new(), b: Vec::new() };
    let d4 = PDrop4 { a: String::new(), b: Vec::new(), c: None, d: 0 };
    let d6 = PDrop6 { f0: String::new(), f1: Vec::new(), f2: 0, f3: false, f4: None, f5: BTreeMap::new() };
    let fl1 = PFlat1 { id: 0, inner: PDrop2 { a: String::new(), b: Vec::new() } };
    let fl2 = PFlat2 { id: String::new(), inner: PDrop4 { a: String::new(), b: Vec::new(), c: None, d: 0 } };
    let fl3 = PFlat3 { id: 0, inner: PCopy3 { a: 0, b: 0, c: 0, d: 0 } };
    let flm = PFlatMap { id: 0, extra: BTreeMap::new() };
    let psk = PSkip { a: 0, b: None, c: None, d: None };
    let et1 = ETag1::A { x: 0, y: 0 };
    let et2 = ETag2::V0(PDrop2 { a: String::new(), b: Vec::new() });
    let ea1 = EAdj1::A(0);
    let eu1 = EUnt1::D(0);
    let eu2 = EUnt2::C(Vec::new());
    let eu3 = EUnt3::A(ETag1::D);

    ser_owned_vec_b(&ks, &p1);
    ser_owned_vec_b(&ks, &p3);
    ser_owned_vec_b(&ks, &d2);
    ser_owned_vec_b(&ks, &d4);
    ser_owned_vec_b(&ks, &d6);
    ser_owned_vec_b(&ks, &fl1);
    ser_owned_vec_b(&ks, &fl2);
    ser_owned_vec_b(&ks, &fl3);
    ser_owned_vec_b(&ks, &flm);
    ser_owned_vec_b(&ks, &psk);
    ser_owned_vec_b(&ks, &et1);
    ser_owned_vec_b(&ks, &et2);
    ser_owned_vec_b(&ks, &ea1);
    ser_owned_vec_b(&ks, &eu1);
    ser_owned_vec_b(&ks, &eu2);
    ser_owned_vec_b(&ks, &eu3);

    // UnkMap with NatKey & NatU64Key
    let um1 = [(NatKey(String::new()), NS1 { a: 0, b: 0 })];
    let um2 = [(NatU64Key(0), NS2 { a: String::new(), b: 0, c: false })];
    let _ = core::hint::black_box(serde_json::to_vec(&UnkMap(&um1)));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(&UnkMap(&um1)));
    let _ = core::hint::black_box(serde_json::to_vec(&UnkMap(&um2)));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(&UnkMap(&um2)));
    let _ = core::hint::black_box(rmp_serde::to_vec(&UnkMap(&um1)));
    let _ = core::hint::black_box(rmp_serde::to_vec_named(&UnkMap(&um2)));

    // Multi-caller Deserialize for serde::__private::de::{ContentDeserializer, FlatMapDeserializer, ...}
    for _ in 0..2 {
        de_tagged_twice::<ETag1>(buf, s);
        de_tagged_twice::<ETag2>(buf, s);
        de_tagged_twice::<EAdj1>(buf, s);
        de_tagged_twice::<EUnt1>(buf, s);
        de_tagged_twice::<EUnt2>(buf, s);
        de_tagged_twice::<EUnt3>(buf, s);
        de_tagged_twice::<PFlat1>(buf, s);
        de_tagged_twice::<PFlat2>(buf, s);
        de_tagged_twice::<PFlat3>(buf, s);
        de_tagged_twice::<PFlatMap>(buf, s);
        de_tagged_twice::<PSkip>(buf, s);
        de_tagged_twice::<Vec<ETag1>>(buf, s);
        de_tagged_twice::<Vec<EUnt1>>(buf, s);
        de_tagged_twice::<Vec<PFlat1>>(buf, s);
        de_tagged_twice::<BTreeMap<String, ETag1>>(buf, s);
        de_tagged_twice::<BTreeMap<String, EAdj1>>(buf, s);
        de_tagged_twice::<Option<ETag1>>(buf, s);
        de_tagged_twice::<Option<EUnt1>>(buf, s);
        de_tagged_twice::<SRawBox>(buf, s);
    }

    if let Ok(f) = File::open(s) { ex_bufwriter(&ns2, f); }
    if let Ok(f) = File::open(s) { ex_bufwriter(&Vec::<NS2>::new(), f); }
    if let Ok(f) = File::open(s) { ex_bufwriter(&BTreeMap::<NatKey, NS2>::new(), f); }
}
