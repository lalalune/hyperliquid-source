#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use serde::de::{self, Deserializer, Error as DeError, Visitor};
use serde::ser::{SerializeMap, SerializeSeq, SerializeStruct, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::num::NonZeroU32;
use std::sync::Arc;

#[derive(Serialize, Deserialize)] pub struct SCopy1 { pub a: u64, pub b: u64 }
#[derive(Serialize, Deserialize)] pub struct SCopy2 { pub a: u64, pub b: u64, pub c: u64 }
#[derive(Serialize, Deserialize)] pub struct SCopy3 { pub a: u64, pub b: u64, pub c: u64, pub d: u64 }
#[derive(Serialize, Deserialize)] pub struct SCopy4 { pub a: u64, pub b: u64, pub c: u64, pub d: u64, pub e: u64, pub f: u64 }
#[derive(Serialize, Deserialize)] pub struct SCopy8 { pub a: [u64; 8], pub b: u64 }
#[derive(Serialize, Deserialize)] pub struct SCopyBool { pub a: u64, pub b: u64, pub c: bool }
#[derive(Serialize, Deserialize)] pub struct SCopyNz { pub a: u64, pub b: u64, pub c: NonZeroU32 }
#[derive(Serialize, Deserialize)] pub struct SCopyU128 { pub a: u128, pub b: u128, pub c: u64 }
#[derive(Serialize, Deserialize)] pub struct SDropStr { pub a: String, pub b: u64 }
#[derive(Serialize, Deserialize)] pub struct SDrop2 { pub a: String, pub b: Vec<u8> }
#[derive(Serialize, Deserialize)] pub struct SDrop3 { pub a: String, pub b: Vec<u8>, pub c: u64 }
#[derive(Serialize, Deserialize)] pub struct SDrop4 { pub a: String, pub b: Vec<u8>, pub c: Option<Vec<u8>>, pub d: u64 }
#[derive(Serialize, Deserialize)] pub struct SDropOpt { pub a: Option<String>, pub b: u64 }
#[derive(Serialize, Deserialize)] pub struct SDropBox { pub a: Box<u64>, pub b: u64 }
#[derive(Serialize, Deserialize)] pub struct SDropMap { pub a: BTreeMap<String, u64>, pub b: u64 }
#[derive(Serialize, Deserialize)] pub struct SDropHMap { pub a: HashMap<String, u64>, pub b: u64 }
#[derive(Serialize, Deserialize)] pub struct SDropU128 { pub a: u128, pub b: String, pub c: u64 }
#[derive(Serialize, Deserialize)] pub struct SDrop8 {
    pub f0: String, pub f1: Vec<u8>, pub f2: u64, pub f3: bool,
    pub f4: Option<String>, pub f5: BTreeMap<String, u64>, pub f6: u64, pub f7: u64,
}
#[derive(Serialize, Deserialize)] pub struct SSkip {
    pub a: u64,
    #[serde(skip_serializing_if = "Option::is_none")] pub b: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pub c: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")] pub d: Option<Vec<u8>>,
}
#[derive(Serialize, Deserialize)] pub struct SFlat {
    pub id: u64,
    #[serde(flatten)] pub inner: SDrop2,
}
#[derive(Serialize, Deserialize)] pub struct STuple2(pub u64, pub String);
#[derive(Serialize, Deserialize)] pub struct STuple3(pub u64, pub u64, pub Vec<u8>);
#[derive(Serialize, Deserialize)] pub struct SNewtype(pub String);
#[derive(Serialize, Deserialize)] pub enum EUnit { A, B, C, D, E, F }
#[derive(Serialize, Deserialize)] pub enum EData { A(u64), B(String), C { x: u64, y: Vec<u8> }, D }
#[derive(Serialize, Deserialize)] #[serde(tag = "type")] pub enum EIntTag { A { x: u64 }, B { y: String, z: Vec<u8> } }
#[derive(Serialize, Deserialize)] #[serde(tag = "t", content = "c")] pub enum EAdjTag { A(u64), B(SDrop2) }
#[derive(Serialize, Deserialize)] #[serde(untagged)] pub enum EUntagged { A(SDrop2), B(SCopy2) }
#[derive(Serialize, Deserialize)] pub struct SRaw { pub a: Box<RawValue>, pub b: u64 }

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

macro_rules! seq_body {
    ($seq:ident, $mk:expr) => {{
        let mut acc: u64 = 0;
        for i in 0..8u64 {
            if let Some(v) = $seq.next_element::<u64>()? {
                acc = acc.wrapping_add(v ^ i);
            } else {
                break;
            }
        }
        if core::hint::black_box(acc) == 0xdead_beef_cafe_babe {
            return Ok($mk);
        }
        Err(A::Error::custom(format_args!("seq err {}", acc)))
    }};
}

macro_rules! map_body {
    ($map:ident, $mk:expr) => {{
        let mut acc: u64 = 0;
        while let Some(k) = $map.next_key::<String>()? {
            let v: u64 = $map.next_value()?;
            acc = acc.wrapping_add(v ^ (k.len() as u64));
        }
        if core::hint::black_box(acc) == 0xdead_beef_cafe_babe {
            return Ok($mk);
        }
        Err(A::Error::custom(format_args!("map err {}", acc)))
    }};
}

macro_rules! str_body {
    ($v:ident, $mk:expr) => {{
        let mut acc: u64 = $v.len() as u64;
        for b in $v.as_bytes() {
            acc = acc.wrapping_mul(31).wrapping_add(*b as u64);
        }
        if core::hint::black_box(acc) == 0xdead_beef_cafe_babe {
            return Ok($mk);
        }
        Err(E::custom(format_args!("str err {}", acc)))
    }};
}

// Multi-caller natural local Visitor suite: calling each serde_json / rmp_serde Deserializer method
// from TWO separate #[inline(never)] functions prevents single-caller inlining of
// deserialize_any / deserialize_struct / deserialize_seq / deserialize_map / deserialize_enum
// while keeping visit_seq / visit_map LOCAL (`e8 PLT32`)!
macro_rules! def_multi_caller_suite {
    ($mod_name:ident, $T:ty, $mk:expr) => {
        mod $mod_name {
            use super::*;
            struct SVis;
            impl<'de> Visitor<'de> for SVis {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("s") }
                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$T, A::Error> { seq_body!(seq, $mk) }
                fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$T, A::Error> { map_body!(map, $mk) }
            }
            struct QVis;
            impl<'de> Visitor<'de> for QVis {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("q") }
                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$T, A::Error> { seq_body!(seq, $mk) }
            }
            struct MVis;
            impl<'de> Visitor<'de> for MVis {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("m") }
                fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$T, A::Error> { map_body!(map, $mk) }
            }
            struct EVis;
            impl<'de> Visitor<'de> for EVis {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("e") }
                fn visit_enum<A: de::EnumAccess<'de>>(self, data: A) -> Result<$T, A::Error> {
                    let (_k, v) = data.variant::<String>()?;
                    let _: () = de::VariantAccess::unit_variant(v)?;
                    if core::hint::black_box(false) { return Ok($mk); }
                    Err(A::Error::custom("enum"))
                }
            }
            struct StrVis;
            impl<'de> Visitor<'de> for StrVis {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("str") }
                fn visit_str<E: DeError>(self, v: &str) -> Result<$T, E> { str_body!(v, $mk) }
                fn visit_borrowed_str<E: DeError>(self, v: &'de str) -> Result<$T, E> { str_body!(v, $mk) }
            }
            #[inline(never)]
            fn call_once(buf: &[u8], s: &str) {
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_struct("S", &[], SVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_seq(QVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_map(MVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_any(SVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_any(QVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_any(MVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_any(StrVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_enum("E", &[], EVis));

                let mut dj = serde_json::Deserializer::from_str(s);
                let _ = core::hint::black_box((&mut dj).deserialize_struct("S", &[], SVis));
                let mut dj = serde_json::Deserializer::from_str(s);
                let _ = core::hint::black_box((&mut dj).deserialize_seq(QVis));
                let mut dj = serde_json::Deserializer::from_str(s);
                let _ = core::hint::black_box((&mut dj).deserialize_map(MVis));
                let mut dj = serde_json::Deserializer::from_str(s);
                let _ = core::hint::black_box((&mut dj).deserialize_any(SVis));
                let mut dj = serde_json::Deserializer::from_str(s);
                let _ = core::hint::black_box((&mut dj).deserialize_enum("E", &[], EVis));

                let mut dj = serde_json::Deserializer::from_reader(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_struct("S", &[], SVis));
                let mut dj = serde_json::Deserializer::from_reader(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_any(SVis));

                let mut dr = rmp_serde::Deserializer::new(buf);
                let _ = core::hint::black_box((&mut dr).deserialize_struct("S", &[], SVis));
                let mut dr = rmp_serde::Deserializer::new(buf);
                let _ = core::hint::black_box((&mut dr).deserialize_any(SVis));
            }
            #[inline(never)]
            pub fn run(buf: &[u8], s: &str) {
                call_once(buf, s);
                // Second distinct call site prevents single-caller inlining of deserialize_*!
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_struct("S", &[], SVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_seq(QVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_map(MVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_any(SVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_any(QVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_any(MVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_any(StrVis));
                let mut dj = serde_json::Deserializer::from_slice(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_enum("E", &[], EVis));

                let mut dj = serde_json::Deserializer::from_str(s);
                let _ = core::hint::black_box((&mut dj).deserialize_struct("S", &[], SVis));
                let mut dj = serde_json::Deserializer::from_str(s);
                let _ = core::hint::black_box((&mut dj).deserialize_seq(QVis));
                let mut dj = serde_json::Deserializer::from_str(s);
                let _ = core::hint::black_box((&mut dj).deserialize_map(MVis));
                let mut dj = serde_json::Deserializer::from_str(s);
                let _ = core::hint::black_box((&mut dj).deserialize_any(SVis));
                let mut dj = serde_json::Deserializer::from_str(s);
                let _ = core::hint::black_box((&mut dj).deserialize_enum("E", &[], EVis));

                let mut dj = serde_json::Deserializer::from_reader(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_struct("S", &[], SVis));
                let mut dj = serde_json::Deserializer::from_reader(buf);
                let _ = core::hint::black_box((&mut dj).deserialize_any(SVis));

                let mut dr = rmp_serde::Deserializer::new(buf);
                let _ = core::hint::black_box((&mut dr).deserialize_struct("S", &[], SVis));
                let mut dr = rmp_serde::Deserializer::new(buf);
                let _ = core::hint::black_box((&mut dr).deserialize_any(SVis));
            }
        }
    };
}

// Multi-caller serializer exerciser: forces standalone Compound::{serialize_key, serialize_value,
// serialize_field, serialize_element} for CompactFormatter, PrettyFormatter, and rmp_serde!
#[inline(never)]
fn ser_twice<T: Serialize>(v: &T, out: &mut Vec<u8>) {
    let _ = core::hint::black_box(serde_json::to_vec(v));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(v));
    let _ = core::hint::black_box(serde_json::to_string(v));
    let _ = core::hint::black_box(serde_json::to_string_pretty(v));
    let _ = core::hint::black_box(serde_json::to_writer(&mut *out, v));
    let _ = core::hint::black_box(serde_json::to_writer_pretty(&mut *out, v));
    let _ = core::hint::black_box(rmp_serde::to_vec(v));
    let _ = core::hint::black_box(rmp_serde::to_vec_named(v));
    let _ = core::hint::black_box(rmp_serde::encode::write(&mut *out, v));
    let _ = core::hint::black_box(rmp_serde::encode::write_named(&mut *out, v));

    // Direct Compound::serialize_key / serialize_value / serialize_field on BOTH formatters
    let mut ser_c = serde_json::Serializer::new(&mut *out);
    if let Ok(mut m) = ser_c.serialize_map(None) {
        let _ = core::hint::black_box(m.serialize_key("k"));
        let _ = core::hint::black_box(m.serialize_value(v));
        let _ = core::hint::black_box(m.serialize_key(v));
        let _ = core::hint::black_box(m.serialize_value(v));
        let _ = core::hint::black_box(SerializeMap::end(m));
    }
    let mut ser_p = serde_json::Serializer::pretty(&mut *out);
    if let Ok(mut m) = ser_p.serialize_map(None) {
        let _ = core::hint::black_box(m.serialize_key("k"));
        let _ = core::hint::black_box(m.serialize_value(v));
        let _ = core::hint::black_box(m.serialize_key(v));
        let _ = core::hint::black_box(m.serialize_value(v));
        let _ = core::hint::black_box(SerializeMap::end(m));
    }
    let mut ser_s = serde_json::Serializer::new(&mut *out);
    if let Ok(mut st) = ser_s.serialize_struct("S", 2) {
        let _ = core::hint::black_box(st.serialize_field("a", v));
        let _ = core::hint::black_box(st.serialize_field("b", v));
        let _ = core::hint::black_box(SerializeStruct::end(st));
    }
    let mut ser_sp = serde_json::Serializer::pretty(&mut *out);
    if let Ok(mut st) = ser_sp.serialize_struct("S", 2) {
        let _ = core::hint::black_box(st.serialize_field("a", v));
        let _ = core::hint::black_box(st.serialize_field("b", v));
        let _ = core::hint::black_box(SerializeStruct::end(st));
    }
    let sl = core::slice::from_ref(v);
    let _ = core::hint::black_box(serde_json::to_vec(&UnkSeq(sl)));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(&UnkSeq(sl)));
    let _ = core::hint::black_box(rmp_serde::to_vec(&UnkSeq(sl)));
    let _ = core::hint::black_box(rmp_serde::to_vec_named(&UnkSeq(sl)));
    let _ = core::hint::black_box(serde_json::to_vec(sl));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(sl));
    let _ = core::hint::black_box(rmp_serde::to_vec(sl));
    let _ = core::hint::black_box(rmp_serde::to_vec_named(sl));
}

#[inline(never)]
fn ex_file_io<T: Serialize + for<'de> Deserialize<'de>>(v: &T, f: File) {
    let mut bw = BufWriter::new(f);
    let _ = core::hint::black_box(serde_json::to_writer(&mut bw, v));
    let _ = core::hint::black_box(serde_json::to_writer_pretty(&mut bw, v));
    let _ = core::hint::black_box(rmp_serde::encode::write(&mut bw, v));
    let _ = core::hint::black_box(rmp_serde::encode::write_named(&mut bw, v));
    if let Ok(f2) = bw.into_inner() {
        let br = BufReader::new(f2);
        let _ = core::hint::black_box(serde_json::from_reader::<_, T>(br));
    }
}

macro_rules! ex_type {
    ($T:ty, $val:expr, $buf:ident, $s:ident, $out:ident) => {{
        let v: $T = core::hint::black_box($val);
        ser_twice(&v, $out);
        let _ = core::hint::black_box(serde_json::from_slice::<$T>($buf));
        let _ = core::hint::black_box(serde_json::from_str::<$T>($s));
        let _ = core::hint::black_box(serde_json::from_reader::<_, $T>($buf));
        let _ = core::hint::black_box(serde_json::from_reader::<_, $T>(BufReader::new($buf)));
        let _ = core::hint::black_box(rmp_serde::from_slice::<$T>($buf));
        let _ = core::hint::black_box(rmp_serde::from_read::<_, $T>($buf));
        let _ = core::hint::black_box(rmp_serde::from_read::<_, $T>(BufReader::new($buf)));
    }};
}

#[repr(C)] struct V40 { v: Vec<u8>, p: [u64; 2] }
#[repr(C)] struct V64 { v: Vec<u8>, p: [u64; 5] }
#[repr(C)] struct V96 { v: Vec<u8>, p: [u64; 9] }
#[repr(C)] struct V128 { v: Vec<u8>, p: [u64; 13] }
#[repr(C)] struct A8 { a: Arc<u64> }

def_multi_caller_suite!(mc_unit, (), ());
def_multi_caller_suite!(mc_bool, bool, false);
def_multi_caller_suite!(mc_u32, u32, 0u32);
def_multi_caller_suite!(mc_u64, u64, 0u64);
def_multi_caller_suite!(mc_u128, u128, 0u128);
def_multi_caller_suite!(mc_opt_u64, Option<u64>, None);
def_multi_caller_suite!(mc_c16, [u64; 2], [0; 2]);
def_multi_caller_suite!(mc_c20, [u8; 20], [0; 20]);
def_multi_caller_suite!(mc_c24, [u64; 3], [0; 3]);
def_multi_caller_suite!(mc_c32, [u64; 4], [0; 4]);
def_multi_caller_suite!(mc_c48, [u64; 6], [0; 6]);
def_multi_caller_suite!(mc_c64, [u64; 8], [0; 8]);
def_multi_caller_suite!(mc_str, String, String::new());
def_multi_caller_suite!(mc_d32, SDropStr, SDropStr { a: String::new(), b: 0 });
def_multi_caller_suite!(mc_d40, V40, V40 { v: Vec::new(), p: [0; 2] });
def_multi_caller_suite!(mc_d48, SDrop2, SDrop2 { a: String::new(), b: Vec::new() });
def_multi_caller_suite!(mc_d56, SDrop3, SDrop3 { a: String::new(), b: Vec::new(), c: 0 });
def_multi_caller_suite!(mc_d64, V64, V64 { v: Vec::new(), p: [0; 5] });
def_multi_caller_suite!(mc_d80, SDrop4, SDrop4 { a: String::new(), b: Vec::new(), c: None, d: 0 });
def_multi_caller_suite!(mc_d96, V96, V96 { v: Vec::new(), p: [0; 9] });
def_multi_caller_suite!(mc_d128, V128, V128 { v: Vec::new(), p: [0; 13] });
def_multi_caller_suite!(mc_dopt, SDropOpt, SDropOpt { a: None, b: 0 });
def_multi_caller_suite!(mc_dbox, SDropBox, SDropBox { a: Box::new(0), b: 0 });
def_multi_caller_suite!(mc_darc, A8, A8 { a: Arc::new(0) });
def_multi_caller_suite!(mc_dmap, SDropMap, SDropMap { a: BTreeMap::new(), b: 0 });
def_multi_caller_suite!(mc_du128, SDropU128, SDropU128 { a: 0, b: String::new(), c: 0 });
def_multi_caller_suite!(mc_cbool, SCopyBool, SCopyBool { a: 0, b: 0, c: false });
def_multi_caller_suite!(mc_cnz, SCopyNz, SCopyNz { a: 0, b: 0, c: NonZeroU32::new(1).unwrap() });

#[inline(never)]
pub fn exercise_all(buf: &[u8], s: &str) {
    let mut out = Vec::new();
    let out_ref = &mut out;
    ex_type!(bool, false, buf, s, out_ref);
    ex_type!(u8, 0u8, buf, s, out_ref);
    ex_type!(u32, 0u32, buf, s, out_ref);
    ex_type!(u64, 0u64, buf, s, out_ref);
    ex_type!(i64, 0i64, buf, s, out_ref);
    ex_type!(f64, 0.0f64, buf, s, out_ref);
    ex_type!(u128, 0u128, buf, s, out_ref);
    ex_type!(String, String::new(), buf, s, out_ref);
    ex_type!(Vec<u8>, Vec::new(), buf, s, out_ref);
    ex_type!(Vec<u64>, Vec::new(), buf, s, out_ref);
    ex_type!(Vec<String>, Vec::new(), buf, s, out_ref);
    ex_type!(SCopy1, SCopy1 { a: 0, b: 0 }, buf, s, out_ref);
    ex_type!(SCopy2, SCopy2 { a: 0, b: 0, c: 0 }, buf, s, out_ref);
    ex_type!(SCopy3, SCopy3 { a: 0, b: 0, c: 0, d: 0 }, buf, s, out_ref);
    ex_type!(SCopy4, SCopy4 { a: 0, b: 0, c: 0, d: 0, e: 0, f: 0 }, buf, s, out_ref);
    ex_type!(SCopy8, SCopy8 { a: [0; 8], b: 0 }, buf, s, out_ref);
    ex_type!(SCopyBool, SCopyBool { a: 0, b: 0, c: false }, buf, s, out_ref);
    ex_type!(SCopyNz, SCopyNz { a: 0, b: 0, c: NonZeroU32::new(1).unwrap() }, buf, s, out_ref);
    ex_type!(SCopyU128, SCopyU128 { a: 0, b: 0, c: 0 }, buf, s, out_ref);
    ex_type!(SDropStr, SDropStr { a: String::new(), b: 0 }, buf, s, out_ref);
    ex_type!(SDrop2, SDrop2 { a: String::new(), b: Vec::new() }, buf, s, out_ref);
    ex_type!(SDrop3, SDrop3 { a: String::new(), b: Vec::new(), c: 0 }, buf, s, out_ref);
    ex_type!(SDrop4, SDrop4 { a: String::new(), b: Vec::new(), c: None, d: 0 }, buf, s, out_ref);
    ex_type!(SDropOpt, SDropOpt { a: None, b: 0 }, buf, s, out_ref);
    ex_type!(SDropBox, SDropBox { a: Box::new(0), b: 0 }, buf, s, out_ref);
    ex_type!(SDropMap, SDropMap { a: BTreeMap::new(), b: 0 }, buf, s, out_ref);
    ex_type!(SDropHMap, SDropHMap { a: HashMap::new(), b: 0 }, buf, s, out_ref);
    ex_type!(SDropU128, SDropU128 { a: 0, b: String::new(), c: 0 }, buf, s, out_ref);
    ex_type!(SDrop8, SDrop8 { f0: String::new(), f1: Vec::new(), f2: 0, f3: false, f4: None, f5: BTreeMap::new(), f6: 0, f7: 0 }, buf, s, out_ref);
    ex_type!(SSkip, SSkip { a: 0, b: None, c: None, d: None }, buf, s, out_ref);
    ex_type!(SFlat, SFlat { id: 0, inner: SDrop2 { a: String::new(), b: Vec::new() } }, buf, s, out_ref);
    ex_type!(STuple2, STuple2(0, String::new()), buf, s, out_ref);
    ex_type!(STuple3, STuple3(0, 0, Vec::new()), buf, s, out_ref);
    ex_type!(SNewtype, SNewtype(String::new()), buf, s, out_ref);
    ex_type!(EUnit, EUnit::A, buf, s, out_ref);
    ex_type!(EData, EData::A(0), buf, s, out_ref);
    ex_type!(EIntTag, EIntTag::A { x: 0 }, buf, s, out_ref);
    ex_type!(EAdjTag, EAdjTag::A(0), buf, s, out_ref);
    ex_type!(EUntagged, EUntagged::B(SCopy2 { a: 0, b: 0, c: 0 }), buf, s, out_ref);
    ex_type!(Vec<SCopy1>, Vec::new(), buf, s, out_ref);
    ex_type!(Vec<SDrop2>, Vec::new(), buf, s, out_ref);
    ex_type!(VecDeque<SDrop2>, VecDeque::new(), buf, s, out_ref);
    ex_type!(BTreeMap<u64, u64>, BTreeMap::new(), buf, s, out_ref);
    ex_type!(BTreeMap<u64, SDrop2>, BTreeMap::new(), buf, s, out_ref);
    ex_type!(BTreeMap<String, u64>, BTreeMap::new(), buf, s, out_ref);
    ex_type!(BTreeMap<String, SDrop2>, BTreeMap::new(), buf, s, out_ref);
    ex_type!(HashMap<u64, u64>, HashMap::new(), buf, s, out_ref);
    ex_type!(HashMap<String, SDrop2>, HashMap::new(), buf, s, out_ref);
    ex_type!(BTreeSet<u64>, BTreeSet::new(), buf, s, out_ref);
    ex_type!(HashSet<String>, HashSet::new(), buf, s, out_ref);
    ex_type!((u64, String), (0, String::new()), buf, s, out_ref);
    ex_type!((u64, u64, SDrop2), (0, 0, SDrop2 { a: String::new(), b: Vec::new() }), buf, s, out_ref);
    ex_type!([u64; 4], [0; 4], buf, s, out_ref);
    ex_type!([u8; 32], [0; 32], buf, s, out_ref);
    ex_type!(Option<SDrop2>, None, buf, s, out_ref);
    ex_type!(Option<SCopy2>, None, buf, s, out_ref);
    ex_type!(serde_json::Value, serde_json::Value::Null, buf, s, out_ref);
    let _ = core::hint::black_box(serde_json::from_slice::<SRaw>(buf));
    let _ = core::hint::black_box(serde_json::from_str::<SRaw>(s));

    if let Ok(f) = File::open(s) {
        ex_file_io(&SDrop2 { a: String::new(), b: Vec::new() }, f);
    }
    if let Ok(f) = File::open(s) {
        ex_file_io(&BTreeMap::<String, SDrop2>::new(), f);
    }
    if let Ok(f) = File::open(s) {
        ex_file_io(&Vec::<SDrop2>::new(), f);
    }

    let m1 = [(String::new(), 0u64)];
    let m2 = [(0u64, SDrop2 { a: String::new(), b: Vec::new() })];
    let _ = core::hint::black_box(serde_json::to_vec(&UnkMap(&m1)));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(&UnkMap(&m1)));
    let _ = core::hint::black_box(serde_json::to_vec(&UnkMap(&m2)));
    let _ = core::hint::black_box(serde_json::to_vec_pretty(&UnkMap(&m2)));
    let _ = core::hint::black_box(rmp_serde::to_vec(&UnkMap(&m1)));
    let _ = core::hint::black_box(rmp_serde::to_vec_named(&UnkMap(&m2)));

    mc_unit::run(buf, s); mc_bool::run(buf, s); mc_u32::run(buf, s); mc_u64::run(buf, s);
    mc_u128::run(buf, s); mc_opt_u64::run(buf, s); mc_c16::run(buf, s); mc_c20::run(buf, s);
    mc_c24::run(buf, s); mc_c32::run(buf, s); mc_c48::run(buf, s); mc_c64::run(buf, s);
    mc_str::run(buf, s); mc_d32::run(buf, s); mc_d40::run(buf, s); mc_d48::run(buf, s);
    mc_d56::run(buf, s); mc_d64::run(buf, s); mc_d80::run(buf, s); mc_d96::run(buf, s);
    mc_d128::run(buf, s); mc_dopt::run(buf, s); mc_dbox::run(buf, s); mc_darc::run(buf, s);
    mc_dmap::run(buf, s); mc_du128::run(buf, s); mc_cbool::run(buf, s); mc_cnz::run(buf, s);
}
