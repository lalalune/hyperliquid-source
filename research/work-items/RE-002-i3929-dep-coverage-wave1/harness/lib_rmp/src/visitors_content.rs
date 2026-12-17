#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, unused_imports, unused_variables)]
use serde::Deserialize;
use serde::de::{self, Deserializer, Error as DeError, Visitor};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::hint::black_box;
use std::num::NonZeroU32;

#[derive(Deserialize, Default, Clone)] pub struct P0;
#[derive(Deserialize, Default, Clone)] pub struct P1(pub u64);
#[derive(Deserialize, Default, Clone)] pub struct P2(pub u64, pub u64);
#[derive(Deserialize, Default, Clone)] pub struct P3(pub u64, pub u64, pub u64);
#[derive(Deserialize, Default, Clone)] pub struct P4(pub [u64; 4]);
#[derive(Deserialize, Default, Clone)] pub struct P6(pub [u64; 6]);
#[derive(Deserialize, Default, Clone)] pub struct P8(pub [u64; 8]);
#[derive(Deserialize, Default, Clone)] pub struct PU8(pub u8);
#[derive(Deserialize, Default, Clone)] pub struct PU16(pub u16);
#[derive(Deserialize, Default, Clone)] pub struct PU32(pub u32);
#[derive(Deserialize, Default, Clone)] pub struct PB(pub bool);
#[derive(Deserialize, Default, Clone)] pub struct PStr(pub String);
#[derive(Deserialize, Default, Clone)] pub struct PStrU(pub String, pub u64);
#[derive(Deserialize, Default, Clone)] pub struct PStr2(pub String, pub Vec<u8>);
#[derive(Deserialize, Default, Clone)] pub struct POptStr(pub Option<String>);
#[derive(Deserialize, Default, Clone)] pub struct PBox(pub Box<u64>);

macro_rules! str_body {
    ($v:ident, $mk:expr) => {{
        let mut acc: u64 = $v.len() as u64;
        for b in $v.as_bytes() { acc = acc.wrapping_mul(31).wrapping_add(*b as u64); }
        if black_box(acc) == 0xdead_beef_cafe_babe { return Ok($mk); }
        Err(E::custom(format_args!("str {}", acc)))
    }};
}
macro_rules! bytes_body {
    ($v:ident, $mk:expr) => {{
        let mut acc: u64 = $v.len() as u64;
        for b in $v { acc = acc.wrapping_mul(31).wrapping_add(*b as u64); }
        if black_box(acc) == 0xdead_beef_cafe_babe { return Ok($mk); }
        Err(E::custom(format_args!("bytes {}", acc)))
    }};
}
macro_rules! num_body {
    ($v:ident, $mk:expr) => {{
        let mut acc: u64 = ($v as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for i in 0..8u64 { acc = acc.rotate_left(7) ^ i; }
        if black_box(acc) == 0xdead_beef_cafe_babe { return Ok($mk); }
        Err(E::custom(format_args!("num {}", acc)))
    }};
}

macro_rules! def_vstr_suite {
    ($fn_name:ident, $T:ty, $mk:expr) => {
        #[inline(never)]
        pub fn $fn_name(raw: &[u8]) {
            struct VStrBytes;
            impl<'de> Visitor<'de> for VStrBytes {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("sb") }
                fn visit_str<E: de::Error>(self, v: &str) -> Result<$T, E> { str_body!(v, $mk) }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<$T, E> { bytes_body!(v, $mk) }
            }
            struct VStrOnly;
            impl<'de> Visitor<'de> for VStrOnly {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("s") }
                fn visit_str<E: de::Error>(self, v: &str) -> Result<$T, E> { str_body!(v, $mk) }
            }
            struct VBytesOnly;
            impl<'de> Visitor<'de> for VBytesOnly {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("b") }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<$T, E> { bytes_body!(v, $mk) }
            }
            struct VStrU64Bytes;
            impl<'de> Visitor<'de> for VStrU64Bytes {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("sub") }
                fn visit_u64<E: de::Error>(self, v: u64) -> Result<$T, E> { num_body!(v, $mk) }
                fn visit_str<E: de::Error>(self, v: &str) -> Result<$T, E> { str_body!(v, $mk) }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<$T, E> { bytes_body!(v, $mk) }
            }
            let mut d1 = rmp_serde::Deserializer::from_read_ref(black_box(raw));
            let _ = black_box(d1.deserialize_any(VStrBytes));
            let mut d2 = rmp_serde::Deserializer::from_read_ref(black_box(raw));
            let _ = black_box(d2.deserialize_any(VStrOnly));
            let mut d3 = rmp_serde::Deserializer::from_read_ref(black_box(raw));
            let _ = black_box(d3.deserialize_any(VBytesOnly));
            let mut d4 = rmp_serde::Deserializer::from_read_ref(black_box(raw));
            let _ = black_box(d4.deserialize_any(VStrU64Bytes));
        }
    };
}

def_vstr_suite!(vs_p0, P0, P0);
def_vstr_suite!(vs_p1, P1, P1(0));
def_vstr_suite!(vs_p2, P2, P2(0,0));
def_vstr_suite!(vs_p3, P3, P3(0,0,0));
def_vstr_suite!(vs_p4, P4, P4([0;4]));
def_vstr_suite!(vs_p6, P6, P6([0;6]));
def_vstr_suite!(vs_p8, P8, P8([0;8]));
def_vstr_suite!(vs_u8, PU8, PU8(0));
def_vstr_suite!(vs_u16, PU16, PU16(0));
def_vstr_suite!(vs_u32, PU32, PU32(0));
def_vstr_suite!(vs_b, PB, PB(false));
def_vstr_suite!(vs_str, PStr, PStr(String::new()));
def_vstr_suite!(vs_stru, PStrU, PStrU(String::new(),0));
def_vstr_suite!(vs_str2, PStr2, PStr2(String::new(),Vec::new()));
def_vstr_suite!(vs_opt, POptStr, POptStr(None));
def_vstr_suite!(vs_box, PBox, PBox(Box::new(0)));
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITC2 { V0 { a: u64, b: u64 }, V1 { a: u64, b: u64 } }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITD2 { V0 { a: String, b: Vec<u8> }, V1 { a: String, b: Vec<u8> } }
#[derive(Deserialize)] #[serde(tag = "t", content = "c")] pub enum Adj2 { V0(PStr2), V1(P2) }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITC3 { V0 { a: u64, b: u64 }, V1 { a: u64, b: u64 }, V2 { a: u64, b: u64 } }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITD3 { V0 { a: String, b: Vec<u8> }, V1 { a: String, b: Vec<u8> }, V2 { a: String, b: Vec<u8> } }
#[derive(Deserialize)] #[serde(tag = "t", content = "c")] pub enum Adj3 { V0(PStr2), V1(P2), V2(PStr2) }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITC4 { V0 { a: u64, b: u64 }, V1 { a: u64, b: u64 }, V2 { a: u64, b: u64 }, V3 { a: u64, b: u64 } }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITD4 { V0 { a: String, b: Vec<u8> }, V1 { a: String, b: Vec<u8> }, V2 { a: String, b: Vec<u8> }, V3 { a: String, b: Vec<u8> } }
#[derive(Deserialize)] #[serde(tag = "t", content = "c")] pub enum Adj4 { V0(PStr2), V1(P2), V2(PStr2), V3(P2) }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITC5 { V0 { a: u64, b: u64 }, V1 { a: u64, b: u64 }, V2 { a: u64, b: u64 }, V3 { a: u64, b: u64 }, V4 { a: u64, b: u64 } }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITD5 { V0 { a: String, b: Vec<u8> }, V1 { a: String, b: Vec<u8> }, V2 { a: String, b: Vec<u8> }, V3 { a: String, b: Vec<u8> }, V4 { a: String, b: Vec<u8> } }
#[derive(Deserialize)] #[serde(tag = "t", content = "c")] pub enum Adj5 { V0(PStr2), V1(P2), V2(PStr2), V3(P2), V4(PStr2) }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITC6 { V0 { a: u64, b: u64 }, V1 { a: u64, b: u64 }, V2 { a: u64, b: u64 }, V3 { a: u64, b: u64 }, V4 { a: u64, b: u64 }, V5 { a: u64, b: u64 } }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITD6 { V0 { a: String, b: Vec<u8> }, V1 { a: String, b: Vec<u8> }, V2 { a: String, b: Vec<u8> }, V3 { a: String, b: Vec<u8> }, V4 { a: String, b: Vec<u8> }, V5 { a: String, b: Vec<u8> } }
#[derive(Deserialize)] #[serde(tag = "t", content = "c")] pub enum Adj6 { V0(PStr2), V1(P2), V2(PStr2), V3(P2), V4(PStr2), V5(P2) }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITC8 { V0 { a: u64, b: u64 }, V1 { a: u64, b: u64 }, V2 { a: u64, b: u64 }, V3 { a: u64, b: u64 }, V4 { a: u64, b: u64 }, V5 { a: u64, b: u64 }, V6 { a: u64, b: u64 }, V7 { a: u64, b: u64 } }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITD8 { V0 { a: String, b: Vec<u8> }, V1 { a: String, b: Vec<u8> }, V2 { a: String, b: Vec<u8> }, V3 { a: String, b: Vec<u8> }, V4 { a: String, b: Vec<u8> }, V5 { a: String, b: Vec<u8> }, V6 { a: String, b: Vec<u8> }, V7 { a: String, b: Vec<u8> } }
#[derive(Deserialize)] #[serde(tag = "t", content = "c")] pub enum Adj8 { V0(PStr2), V1(P2), V2(PStr2), V3(P2), V4(PStr2), V5(P2), V6(PStr2), V7(P2) }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITC12 { V0 { a: u64, b: u64 }, V1 { a: u64, b: u64 }, V2 { a: u64, b: u64 }, V3 { a: u64, b: u64 }, V4 { a: u64, b: u64 }, V5 { a: u64, b: u64 }, V6 { a: u64, b: u64 }, V7 { a: u64, b: u64 }, V8 { a: u64, b: u64 }, V9 { a: u64, b: u64 }, V10 { a: u64, b: u64 }, V11 { a: u64, b: u64 } }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITD12 { V0 { a: String, b: Vec<u8> }, V1 { a: String, b: Vec<u8> }, V2 { a: String, b: Vec<u8> }, V3 { a: String, b: Vec<u8> }, V4 { a: String, b: Vec<u8> }, V5 { a: String, b: Vec<u8> }, V6 { a: String, b: Vec<u8> }, V7 { a: String, b: Vec<u8> }, V8 { a: String, b: Vec<u8> }, V9 { a: String, b: Vec<u8> }, V10 { a: String, b: Vec<u8> }, V11 { a: String, b: Vec<u8> } }
#[derive(Deserialize)] #[serde(tag = "t", content = "c")] pub enum Adj12 { V0(PStr2), V1(P2), V2(PStr2), V3(P2), V4(PStr2), V5(P2), V6(PStr2), V7(P2), V8(PStr2), V9(P2), V10(PStr2), V11(P2) }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITC16 { V0 { a: u64, b: u64 }, V1 { a: u64, b: u64 }, V2 { a: u64, b: u64 }, V3 { a: u64, b: u64 }, V4 { a: u64, b: u64 }, V5 { a: u64, b: u64 }, V6 { a: u64, b: u64 }, V7 { a: u64, b: u64 }, V8 { a: u64, b: u64 }, V9 { a: u64, b: u64 }, V10 { a: u64, b: u64 }, V11 { a: u64, b: u64 }, V12 { a: u64, b: u64 }, V13 { a: u64, b: u64 }, V14 { a: u64, b: u64 }, V15 { a: u64, b: u64 } }
#[derive(Deserialize)] #[serde(tag = "type", rename_all = "camelCase")] pub enum ITD16 { V0 { a: String, b: Vec<u8> }, V1 { a: String, b: Vec<u8> }, V2 { a: String, b: Vec<u8> }, V3 { a: String, b: Vec<u8> }, V4 { a: String, b: Vec<u8> }, V5 { a: String, b: Vec<u8> }, V6 { a: String, b: Vec<u8> }, V7 { a: String, b: Vec<u8> }, V8 { a: String, b: Vec<u8> }, V9 { a: String, b: Vec<u8> }, V10 { a: String, b: Vec<u8> }, V11 { a: String, b: Vec<u8> }, V12 { a: String, b: Vec<u8> }, V13 { a: String, b: Vec<u8> }, V14 { a: String, b: Vec<u8> }, V15 { a: String, b: Vec<u8> } }
#[derive(Deserialize)] #[serde(tag = "t", content = "c")] pub enum Adj16 { V0(PStr2), V1(P2), V2(PStr2), V3(P2), V4(PStr2), V5(P2), V6(PStr2), V7(P2), V8(PStr2), V9(P2), V10(PStr2), V11(P2), V12(PStr2), V13(P2), V14(PStr2), V15(P2) }

pub fn run_vc(raw: &[u8]) {
    let s = core::str::from_utf8(raw).unwrap_or("{}");

    vs_p0(raw);
    vs_p1(raw);
    vs_p2(raw);
    vs_p3(raw);
    vs_p4(raw);
    vs_p6(raw);
    vs_p8(raw);
    vs_u8(raw);
    vs_u16(raw);
    vs_u32(raw);
    vs_b(raw);
    vs_str(raw);
    vs_stru(raw);
    vs_str2(raw);
    vs_opt(raw);
    vs_box(raw);
    let _ = black_box(serde_json::from_slice::<ITC2>(raw));
    let _ = black_box(serde_json::from_str::<ITC2>(s));
    let _ = black_box(rmp_serde::from_slice::<ITC2>(raw));
    let _ = black_box(serde_json::from_slice::<ITD2>(raw));
    let _ = black_box(serde_json::from_str::<ITD2>(s));
    let _ = black_box(rmp_serde::from_slice::<ITD2>(raw));
    let _ = black_box(serde_json::from_slice::<Adj2>(raw));
    let _ = black_box(serde_json::from_str::<Adj2>(s));
    let _ = black_box(rmp_serde::from_slice::<Adj2>(raw));
    let _ = black_box(serde_json::from_slice::<ITC3>(raw));
    let _ = black_box(serde_json::from_str::<ITC3>(s));
    let _ = black_box(rmp_serde::from_slice::<ITC3>(raw));
    let _ = black_box(serde_json::from_slice::<ITD3>(raw));
    let _ = black_box(serde_json::from_str::<ITD3>(s));
    let _ = black_box(rmp_serde::from_slice::<ITD3>(raw));
    let _ = black_box(serde_json::from_slice::<Adj3>(raw));
    let _ = black_box(serde_json::from_str::<Adj3>(s));
    let _ = black_box(rmp_serde::from_slice::<Adj3>(raw));
    let _ = black_box(serde_json::from_slice::<ITC4>(raw));
    let _ = black_box(serde_json::from_str::<ITC4>(s));
    let _ = black_box(rmp_serde::from_slice::<ITC4>(raw));
    let _ = black_box(serde_json::from_slice::<ITD4>(raw));
    let _ = black_box(serde_json::from_str::<ITD4>(s));
    let _ = black_box(rmp_serde::from_slice::<ITD4>(raw));
    let _ = black_box(serde_json::from_slice::<Adj4>(raw));
    let _ = black_box(serde_json::from_str::<Adj4>(s));
    let _ = black_box(rmp_serde::from_slice::<Adj4>(raw));
    let _ = black_box(serde_json::from_slice::<ITC5>(raw));
    let _ = black_box(serde_json::from_str::<ITC5>(s));
    let _ = black_box(rmp_serde::from_slice::<ITC5>(raw));
    let _ = black_box(serde_json::from_slice::<ITD5>(raw));
    let _ = black_box(serde_json::from_str::<ITD5>(s));
    let _ = black_box(rmp_serde::from_slice::<ITD5>(raw));
    let _ = black_box(serde_json::from_slice::<Adj5>(raw));
    let _ = black_box(serde_json::from_str::<Adj5>(s));
    let _ = black_box(rmp_serde::from_slice::<Adj5>(raw));
    let _ = black_box(serde_json::from_slice::<ITC6>(raw));
    let _ = black_box(serde_json::from_str::<ITC6>(s));
    let _ = black_box(rmp_serde::from_slice::<ITC6>(raw));
    let _ = black_box(serde_json::from_slice::<ITD6>(raw));
    let _ = black_box(serde_json::from_str::<ITD6>(s));
    let _ = black_box(rmp_serde::from_slice::<ITD6>(raw));
    let _ = black_box(serde_json::from_slice::<Adj6>(raw));
    let _ = black_box(serde_json::from_str::<Adj6>(s));
    let _ = black_box(rmp_serde::from_slice::<Adj6>(raw));
    let _ = black_box(serde_json::from_slice::<ITC8>(raw));
    let _ = black_box(serde_json::from_str::<ITC8>(s));
    let _ = black_box(rmp_serde::from_slice::<ITC8>(raw));
    let _ = black_box(serde_json::from_slice::<ITD8>(raw));
    let _ = black_box(serde_json::from_str::<ITD8>(s));
    let _ = black_box(rmp_serde::from_slice::<ITD8>(raw));
    let _ = black_box(serde_json::from_slice::<Adj8>(raw));
    let _ = black_box(serde_json::from_str::<Adj8>(s));
    let _ = black_box(rmp_serde::from_slice::<Adj8>(raw));
    let _ = black_box(serde_json::from_slice::<ITC12>(raw));
    let _ = black_box(serde_json::from_str::<ITC12>(s));
    let _ = black_box(rmp_serde::from_slice::<ITC12>(raw));
    let _ = black_box(serde_json::from_slice::<ITD12>(raw));
    let _ = black_box(serde_json::from_str::<ITD12>(s));
    let _ = black_box(rmp_serde::from_slice::<ITD12>(raw));
    let _ = black_box(serde_json::from_slice::<Adj12>(raw));
    let _ = black_box(serde_json::from_str::<Adj12>(s));
    let _ = black_box(rmp_serde::from_slice::<Adj12>(raw));
    let _ = black_box(serde_json::from_slice::<ITC16>(raw));
    let _ = black_box(serde_json::from_str::<ITC16>(s));
    let _ = black_box(rmp_serde::from_slice::<ITC16>(raw));
    let _ = black_box(serde_json::from_slice::<ITD16>(raw));
    let _ = black_box(serde_json::from_str::<ITD16>(s));
    let _ = black_box(rmp_serde::from_slice::<ITD16>(raw));
    let _ = black_box(serde_json::from_slice::<Adj16>(raw));
    let _ = black_box(serde_json::from_str::<Adj16>(s));
    let _ = black_box(rmp_serde::from_slice::<Adj16>(raw));
}
