#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use serde::de::{self, Deserializer, Error as DeError, Visitor};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::num::NonZeroU32;
use std::sync::Arc;

// Real #[derive(Deserialize)] structs & enums across Rust return-value ABIs
#[derive(Deserialize)] pub struct SCopy1 { pub a: u64, pub b: u64 }
#[derive(Deserialize)] pub struct SCopy2 { pub a: u64, pub b: u64, pub c: u64 }
#[derive(Deserialize)] pub struct SCopy3 { pub a: u64, pub b: u64, pub c: u64, pub d: u64 }
#[derive(Deserialize)] pub struct SCopy4 { pub a: u64, pub b: u64, pub c: u64, pub d: u64, pub e: u64, pub f: u64 }
#[derive(Deserialize)] pub struct SCopy8 { pub a: [u64; 8], pub b: u64 }
#[derive(Deserialize)] pub struct SCopyBool { pub a: u64, pub b: u64, pub c: bool }
#[derive(Deserialize)] pub struct SCopyNz { pub a: u64, pub b: u64, pub c: NonZeroU32 }
#[derive(Deserialize)] pub struct SCopyU128 { pub a: u128, pub b: u128, pub c: u64 }
#[derive(Deserialize)] pub struct SDropStr { pub a: String, pub b: u64 }
#[derive(Deserialize)] pub struct SDrop2 { pub a: String, pub b: Vec<u8> }
#[derive(Deserialize)] pub struct SDrop3 { pub a: String, pub b: Vec<u8>, pub c: u64 }
#[derive(Deserialize)] pub struct SDrop4 { pub a: String, pub b: Vec<u8>, pub c: Option<Vec<u8>>, pub d: u64 }
#[derive(Deserialize)] pub struct SDropOpt { pub a: Option<String>, pub b: u64 }
#[derive(Deserialize)] pub struct SDropBox { pub a: Box<u64>, pub b: u64 }
#[derive(Deserialize)] pub struct SDropMap { pub a: BTreeMap<String, u64>, pub b: u64 }
#[derive(Deserialize)] pub struct SDropHMap { pub a: HashMap<String, u64>, pub b: u64 }
#[derive(Deserialize)] pub struct SDropU128 { pub a: u128, pub b: String, pub c: u64 }
#[derive(Deserialize)] pub struct SDrop8 {
    pub f0: String, pub f1: Vec<u8>, pub f2: u64, pub f3: bool,
    pub f4: Option<String>, pub f5: BTreeMap<String, u64>, pub f6: u64, pub f7: u64,
}
#[derive(Deserialize)] pub struct STuple2(pub u64, pub String);
#[derive(Deserialize)] pub struct STuple3(pub u64, pub u64, pub Vec<u8>);
#[derive(Deserialize)] pub struct SNewtype(pub String);
#[derive(Deserialize)] pub enum EUnit { A, B, C, D, E, F }
#[derive(Deserialize)] pub enum EData { A(u64), B(String), C { x: u64, y: Vec<u8> }, D }
#[derive(Deserialize)] #[serde(tag = "type")] pub enum EIntTag { A { x: u64 }, B { y: String, z: Vec<u8> } }
#[derive(Deserialize)] #[serde(tag = "t", content = "c")] pub enum EAdjTag { A(u64), B(SDrop2) }
#[derive(Deserialize)] #[serde(untagged)] pub enum EUntagged { A(SDrop2), B(SCopy2) }

// Helper to keep visit_* naturally non-inlined WITHOUT #[inline(never)] so LLVM internalizes them
// as LOCAL (`e8 PLT32`, 5B) while `rmp_serde::decode::any_num` stays GLOBAL (`ff 15 GOTPCREL`, 6B).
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

macro_rules! def_natural_suite {
    ($fn_name:ident, $T:ty, $mk:expr) => {
        #[inline(never)]
        pub fn $fn_name(buf: &[u8]) {
            // 1. Struct visitor (visit_seq + visit_map): Both (runtime allow_bytes), False, True
            struct SBoth;
            impl<'de> Visitor<'de> for SBoth {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("sb") }
                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$T, A::Error> { seq_body!(seq, $mk) }
                fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$T, A::Error> { map_body!(map, $mk) }
            }
            struct SFalse;
            impl<'de> Visitor<'de> for SFalse {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("sf") }
                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$T, A::Error> { seq_body!(seq, $mk) }
                fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$T, A::Error> { map_body!(map, $mk) }
            }
            struct STrue;
            impl<'de> Visitor<'de> for STrue {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("st") }
                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$T, A::Error> { seq_body!(seq, $mk) }
                fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$T, A::Error> { map_body!(map, $mk) }
            }
            // 2. Seq-only visitor (Vec/tuple/array): Both & False
            struct QBoth;
            impl<'de> Visitor<'de> for QBoth {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("qb") }
                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$T, A::Error> { seq_body!(seq, $mk) }
            }
            struct QFalse;
            impl<'de> Visitor<'de> for QFalse {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("qf") }
                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$T, A::Error> { seq_body!(seq, $mk) }
            }
            // 3. Map-only visitor (BTreeMap/HashMap): Both & False
            struct MBoth;
            impl<'de> Visitor<'de> for MBoth {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("mb") }
                fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$T, A::Error> { map_body!(map, $mk) }
            }
            struct MFalse;
            impl<'de> Visitor<'de> for MFalse {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("mf") }
                fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$T, A::Error> { map_body!(map, $mk) }
            }
            // 4. Str + BorrowedStr visitor (enums / custom string types)
            struct StrBoth;
            impl<'de> Visitor<'de> for StrBoth {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("str") }
                fn visit_str<E: DeError>(self, v: &str) -> Result<$T, E> { str_body!(v, $mk) }
                fn visit_borrowed_str<E: DeError>(self, v: &'de str) -> Result<$T, E> { str_body!(v, $mk) }
            }
            // 5. Enum-like visitor (visit_str + visit_map + visit_seq)
            struct AllBoth;
            impl<'de> Visitor<'de> for AllBoth {
                type Value = $T;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("all") }
                fn visit_str<E: DeError>(self, v: &str) -> Result<$T, E> { str_body!(v, $mk) }
                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$T, A::Error> { seq_body!(seq, $mk) }
                fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$T, A::Error> { map_body!(map, $mk) }
            }

            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_struct("S", &[], SBoth));
            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_any(SBoth));
            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_struct("S", &[], SFalse));
            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_any(STrue));

            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_seq(QBoth));
            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_any(QBoth));
            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_seq(QFalse));

            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_map(MBoth));
            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_any(MBoth));
            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_map(MFalse));

            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_str(StrBoth));
            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_any(StrBoth));

            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_struct("S", &[], AllBoth));
            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_any(AllBoth));
        }
    };
}

// Local NoNiche+Drop structs WITHOUT #[inline(never)] on visit_* or drop
macro_rules! def_noniche_drop_suite {
    ($fn_name:ident, $words:literal) => {
        #[inline(never)]
        pub fn $fn_name(buf: &[u8]) {
            #[repr(C)]
            struct D { p: [u64; $words] }
            impl Drop for D {
                fn drop(&mut self) {
                    let mut s = 0u64;
                    for x in &self.p { s = s.wrapping_add(*x); }
                    core::hint::black_box(s);
                }
            }
            struct SBoth;
            impl<'de> Visitor<'de> for SBoth {
                type Value = D;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("dn") }
                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<D, A::Error> { seq_body!(seq, D { p: [0; $words] }) }
                fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<D, A::Error> { map_body!(map, D { p: [0; $words] }) }
            }
            struct SFalse;
            impl<'de> Visitor<'de> for SFalse {
                type Value = D;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("dnf") }
                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<D, A::Error> { seq_body!(seq, D { p: [0; $words] }) }
                fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<D, A::Error> { map_body!(map, D { p: [0; $words] }) }
            }
            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_struct("S", &[], SBoth));
            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_any(SBoth));
            let mut de = rmp_serde::Deserializer::from_read_ref(buf);
            let _ = core::hint::black_box((&mut de).deserialize_struct("S", &[], SFalse));
        }
    };
}

// Non-ZST (stateful) Visitor (e.g. DeserializeSeed / ExpectedInMap / usize state)
#[inline(never)]
pub fn ns_stateful(buf: &[u8]) {
    struct V8(usize);
    impl<'de> Visitor<'de> for V8 {
        type Value = SDrop2;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "v{}", self.0) }
        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<SDrop2, A::Error> {
            seq_body!(seq, SDrop2 { a: String::new(), b: Vec::new() })
        }
        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<SDrop2, A::Error> {
            map_body!(map, SDrop2 { a: String::new(), b: Vec::new() })
        }
    }
    struct V16(usize, usize);
    impl<'de> Visitor<'de> for V16 {
        type Value = SDrop2;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "v{}_{}", self.0, self.1) }
        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<SDrop2, A::Error> {
            seq_body!(seq, SDrop2 { a: String::new(), b: Vec::new() })
        }
        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<SDrop2, A::Error> {
            map_body!(map, SDrop2 { a: String::new(), b: Vec::new() })
        }
    }
    let mut de = rmp_serde::Deserializer::from_read_ref(buf);
    let _ = core::hint::black_box((&mut de).deserialize_struct("S", &[], V8(buf.len())));
    let mut de = rmp_serde::Deserializer::from_read_ref(buf);
    let _ = core::hint::black_box((&mut de).deserialize_any(V8(buf.len())));
    let mut de = rmp_serde::Deserializer::from_read_ref(buf);
    let _ = core::hint::black_box((&mut de).deserialize_struct("S", &[], V16(buf.len(), 7)));
    let mut de = rmp_serde::Deserializer::from_read_ref(buf);
    let _ = core::hint::black_box((&mut de).deserialize_any(V16(buf.len(), 7)));
}

#[repr(C)] struct V40 { v: Vec<u8>, p: [u64; 2] }
#[repr(C)] struct V64 { v: Vec<u8>, p: [u64; 5] }
#[repr(C)] struct V96 { v: Vec<u8>, p: [u64; 9] }
#[repr(C)] struct V128 { v: Vec<u8>, p: [u64; 13] }
#[repr(C)] struct V160 { v: Vec<u8>, p: [u64; 17] }
#[repr(C)] struct A8 { a: Arc<u64> }

def_natural_suite!(nl_unit, (), ());
def_natural_suite!(nl_bool, bool, false);
def_natural_suite!(nl_u32, u32, 0u32);
def_natural_suite!(nl_u64, u64, 0u64);
def_natural_suite!(nl_u128, u128, 0u128);
def_natural_suite!(nl_opt_u64, Option<u64>, None);
def_natural_suite!(nl_c16, [u64; 2], [0; 2]);
def_natural_suite!(nl_c20, [u8; 20], [0; 20]);
def_natural_suite!(nl_c24, [u64; 3], [0; 3]);
def_natural_suite!(nl_c32, [u64; 4], [0; 4]);
def_natural_suite!(nl_c40, [u64; 5], [0; 5]);
def_natural_suite!(nl_c48, [u64; 6], [0; 6]);
def_natural_suite!(nl_c64, [u64; 8], [0; 8]);
def_natural_suite!(nl_c96, [u64; 12], [0; 12]);
def_natural_suite!(nl_str, String, String::new());
def_natural_suite!(nl_d32, SDropStr, SDropStr { a: String::new(), b: 0 });
def_natural_suite!(nl_d40, V40, V40 { v: Vec::new(), p: [0; 2] });
def_natural_suite!(nl_d48, SDrop2, SDrop2 { a: String::new(), b: Vec::new() });
def_natural_suite!(nl_d56, SDrop3, SDrop3 { a: String::new(), b: Vec::new(), c: 0 });
def_natural_suite!(nl_d64, V64, V64 { v: Vec::new(), p: [0; 5] });
def_natural_suite!(nl_d80, SDrop4, SDrop4 { a: String::new(), b: Vec::new(), c: None, d: 0 });
def_natural_suite!(nl_d96, V96, V96 { v: Vec::new(), p: [0; 9] });
def_natural_suite!(nl_d128, V128, V128 { v: Vec::new(), p: [0; 13] });
def_natural_suite!(nl_d160, V160, V160 { v: Vec::new(), p: [0; 17] });
def_natural_suite!(nl_dopt, SDropOpt, SDropOpt { a: None, b: 0 });
def_natural_suite!(nl_dbox, SDropBox, SDropBox { a: Box::new(0), b: 0 });
def_natural_suite!(nl_darc, A8, A8 { a: Arc::new(0) });
def_natural_suite!(nl_dmap, SDropMap, SDropMap { a: BTreeMap::new(), b: 0 });
def_natural_suite!(nl_du128, SDropU128, SDropU128 { a: 0, b: String::new(), c: 0 });
def_natural_suite!(nl_cbool, SCopyBool, SCopyBool { a: 0, b: 0, c: false });
def_natural_suite!(nl_cnz, SCopyNz, SCopyNz { a: 0, b: 0, c: NonZeroU32::new(1).unwrap() });

def_noniche_drop_suite!(dn_2, 2);
def_noniche_drop_suite!(dn_4, 4);
def_noniche_drop_suite!(dn_6, 6);
def_noniche_drop_suite!(dn_8, 8);
def_noniche_drop_suite!(dn_12, 12);
def_noniche_drop_suite!(dn_16, 16);

#[inline(never)]
pub fn exercise_all(buf: &[u8]) {
    let _ = core::hint::black_box(rmp_serde::from_slice::<SCopy1>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SCopy2>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SCopy3>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SCopy4>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SCopy8>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SCopyBool>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SCopyNz>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SCopyU128>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SDropStr>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SDrop2>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SDrop3>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SDrop4>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SDropOpt>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SDropBox>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SDropMap>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SDropHMap>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SDropU128>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SDrop8>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<STuple2>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<STuple3>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<SNewtype>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<EUnit>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<EData>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<EIntTag>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<EAdjTag>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<EUntagged>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<Vec<u64>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<Vec<String>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<Vec<SCopy1>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<Vec<SDrop2>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<VecDeque<SDrop2>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<BTreeMap<u64, u64>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<BTreeMap<u64, SDrop2>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<BTreeMap<String, u64>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<BTreeMap<String, SDrop2>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<HashMap<u64, u64>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<HashMap<String, SDrop2>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<BTreeSet<u64>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<HashSet<String>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<(u64, String)>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<(u64, u64, SDrop2)>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<[u64; 4]>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<[u8; 32]>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<Option<SDrop2>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<Option<SCopy2>>(buf));

    nl_unit(buf); nl_bool(buf); nl_u32(buf); nl_u64(buf); nl_u128(buf); nl_opt_u64(buf);
    nl_c16(buf); nl_c20(buf); nl_c24(buf); nl_c32(buf); nl_c40(buf); nl_c48(buf); nl_c64(buf); nl_c96(buf);
    nl_str(buf); nl_d32(buf); nl_d40(buf); nl_d48(buf); nl_d56(buf); nl_d64(buf);
    nl_d80(buf); nl_d96(buf); nl_d128(buf); nl_d160(buf);
    nl_dopt(buf); nl_dbox(buf); nl_darc(buf); nl_dmap(buf); nl_du128(buf);
    nl_cbool(buf); nl_cnz(buf);

    dn_2(buf); dn_4(buf); dn_6(buf); dn_8(buf); dn_12(buf); dn_16(buf);
    ns_stateful(buf);
}
