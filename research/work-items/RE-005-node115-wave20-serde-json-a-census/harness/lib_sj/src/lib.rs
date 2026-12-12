#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]
//! Wave-20 serde_json monomorphization harness (RE-005, node #115).
//!
//! Independently authored driver code: it only instantiates unmodified crates.io
//! `serde_json 1.0.154` (`raw_value`) / `serde 1.0.229` generics over std field
//! types and opaque out-of-line Serialize/Deserialize stand-ins, so that the
//! compiler emits the same generic serde_json bodies (`SerializeStruct::serialize_field`,
//! `SerializeMap::serialize_key`, `Deserializer::deserialize_*` ...) that node #115
//! instantiates over its own types.

use serde::de::Deserializer;
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hint::black_box;

/// Opaque value with an out-of-line Serialize so `T::serialize` stays a call.
#[derive(Default, Clone)]
pub struct OpaqueA(pub u64, pub u64, pub String);
impl Serialize for OpaqueA {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut t = s.serialize_tuple(3)?;
        t.serialize_element(&self.0)?;
        t.serialize_element(&self.1)?;
        t.serialize_element(&self.2)?;
        t.end()
    }
}
impl<'de> Deserialize<'de> for OpaqueA {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (a, b, c) = <(u64, u64, String)>::deserialize(d)?;
        Ok(OpaqueA(a, b, c))
    }
}

/// Display-backed value serialized with `Serializer::collect_str`
/// (exercises serde_json's `Adapter` -> `format_escaped_str_contents` path).
#[derive(Default, Clone)]
pub struct DispU64(pub u64);
impl Serialize for DispU64 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
impl<'de> Deserialize<'de> for DispU64 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map(DispU64).map_err(serde::de::Error::custom)
    }
}


macro_rules! opaque_elem {
    ($name:ident, $int:ty) => {
        /// Fixed-layout element with out-of-line Serialize/Deserialize.
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name<const N: usize>(pub [$int; N]);
        impl<const N: usize> Default for $name<N> {
            fn default() -> Self {
                $name([0; N])
            }
        }
        impl<const N: usize> Serialize for $name<N> {
            #[inline(never)]
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_u64(self.0[0] as u64 ^ N as u64)
            }
        }
        impl<'de, const N: usize> Deserialize<'de> for $name<N> {
            #[inline(never)]
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let v = u64::deserialize(d)?;
                let mut a = [0 as $int; N];
                a[0] = v as $int;
                Ok($name(a))
            }
        }
    };
}
opaque_elem!(O8, u64);
opaque_elem!(O4, u32);
opaque_elem!(O1, u8);
opaque_elem!(O16, u128);

macro_rules! sj_suite {
    ($m:ident, $t:ty) => {
        pub mod $m {
            use super::*;
            #[derive(Serialize, Deserialize, Default)]
            pub struct S3 {
                pub fa: $t,
                pub fb: $t,
                pub fc: $t,
            }
            #[derive(Serialize, Deserialize, Default)]
            pub struct S2 {
                pub ga: u64,
                pub gb: $t,
            }
            #[inline(never)]
            pub fn ser(v: &S3, w: &S2) -> usize {
                let mut n = 0usize;
                n += serde_json::to_vec(v).map(|x| x.len()).unwrap_or(1);
                n += serde_json::to_vec(w).map(|x| x.len()).unwrap_or(1);
                n += serde_json::to_string(v).map(|x| x.len()).unwrap_or(1);
                n += serde_json::to_vec_pretty(v).map(|x| x.len()).unwrap_or(1);
                n += serde_json::to_vec_pretty(w).map(|x| x.len()).unwrap_or(1);
                n += serde_json::to_string_pretty(w).map(|x| x.len()).unwrap_or(1);
                n
            }
            #[inline(never)]
            pub fn de(b: &[u8], s: &str) -> usize {
                let mut n = 0usize;
                if let Ok(x) = serde_json::from_slice::<S3>(b) { n += black_box(&x) as *const _ as usize & 1; }
                if let Ok(x) = serde_json::from_str::<S3>(s) { n += black_box(&x) as *const _ as usize & 1; }
                if let Ok(x) = serde_json::from_slice::<S2>(b) { n += black_box(&x) as *const _ as usize & 1; }
                if let Ok(x) = serde_json::from_str::<S2>(s) { n += black_box(&x) as *const _ as usize & 1; }
                n
            }
            #[inline(never)]
            pub fn run(b: &[u8], s: &str) -> usize {
                let v: S3 = black_box(S3::default());
                let w: S2 = black_box(S2::default());
                ser(&v, &w) + de(b, s)
            }
        }
    };
}


/// Mixed-layout `Vec::reserve` callers so the crate-local
/// `RawVecInner::reserve::do_reserve_and_handle` keeps its layout arguments
/// (node #115 calls it with many element layouts).
#[inline(never)]
pub fn reserve_mix(k: usize) -> usize {
    let mut a: Vec<u64> = Vec::new();
    a.reserve(black_box(k));
    let mut b: Vec<(u64, u64, u64)> = Vec::new();
    b.reserve(black_box(k));
    let mut c: Vec<u32> = Vec::new();
    c.reserve(black_box(k));
    let mut d: Vec<String> = Vec::new();
    d.reserve(black_box(k));
    a.capacity() + b.capacity() + c.capacity() + d.capacity()
}


pub mod zoo;
sj_suite!(t_u64, u64);
sj_suite!(t_u32, u32);
sj_suite!(t_u16, u16);
sj_suite!(t_u8, u8);
sj_suite!(t_i64, i64);
sj_suite!(t_i32, i32);
sj_suite!(t_usize, usize);
sj_suite!(t_bool, bool);
sj_suite!(t_f64, f64);
sj_suite!(t_f32, f32);
sj_suite!(t_u128, u128);
sj_suite!(t_i128, i128);
sj_suite!(t_string, String);
sj_suite!(t_opt_u64, Option<u64>);
sj_suite!(t_opt_u32, Option<u32>);
sj_suite!(t_opt_bool, Option<bool>);
sj_suite!(t_opt_f64, Option<f64>);
sj_suite!(t_opt_string, Option<String>);
sj_suite!(t_vec_u64, Vec<u64>);
sj_suite!(t_vec_u8, Vec<u8>);
sj_suite!(t_vec_string, Vec<String>);
sj_suite!(t_vec_u32, Vec<u32>);
sj_suite!(t_vec_f64, Vec<f64>);
sj_suite!(t_vec_bool, Vec<bool>);
sj_suite!(t_vec_tu64, Vec<(u64, u64)>);
sj_suite!(t_tu64, (u64, u64));
sj_suite!(t_arr_u8_32, [u8; 32]);
sj_suite!(t_arr_u8_20, [u8; 20]);
sj_suite!(t_btree_s_u64, BTreeMap<String, u64>);
sj_suite!(t_btree_u64_u64, BTreeMap<u64, u64>);
sj_suite!(t_hmap_s_s, HashMap<String, String>);
sj_suite!(t_hset_u64, HashSet<u64>);
sj_suite!(t_bset_u64, BTreeSet<u64>);
sj_suite!(t_value, serde_json::Value);
sj_suite!(t_char, char);
sj_suite!(t_unit, ());
sj_suite!(t_disp, DispU64);
sj_suite!(t_opaque, OpaqueA);
sj_suite!(t_opt_opaque, Option<OpaqueA>);
sj_suite!(t_vec_opaque, Vec<OpaqueA>);
sj_suite!(t_box_opaque, Box<OpaqueA>);
sj_suite!(t_vec_o8_1, Vec<O8<1>>);
sj_suite!(t_vdq_o8_1, VecDeque<O8<1>>);
sj_suite!(t_opt_o8_1, Option<O8<1>>);
sj_suite!(t_box_o8_1, Box<O8<1>>);
sj_suite!(t_bms_o8_1, BTreeMap<String, O8<1>>);
sj_suite!(t_hms_o8_1, HashMap<String, O8<1>>);
sj_suite!(t_bmu_o8_1, BTreeMap<u64, O8<1>>);
sj_suite!(t_arr2_o8_1, [O8<1>; 2]);
sj_suite!(t_vec_o8_2, Vec<O8<2>>);
sj_suite!(t_vdq_o8_2, VecDeque<O8<2>>);
sj_suite!(t_opt_o8_2, Option<O8<2>>);
sj_suite!(t_box_o8_2, Box<O8<2>>);
sj_suite!(t_bms_o8_2, BTreeMap<String, O8<2>>);
sj_suite!(t_hms_o8_2, HashMap<String, O8<2>>);
sj_suite!(t_bmu_o8_2, BTreeMap<u64, O8<2>>);
sj_suite!(t_arr2_o8_2, [O8<2>; 2]);
sj_suite!(t_vec_o8_3, Vec<O8<3>>);
sj_suite!(t_vdq_o8_3, VecDeque<O8<3>>);
sj_suite!(t_opt_o8_3, Option<O8<3>>);
sj_suite!(t_box_o8_3, Box<O8<3>>);
sj_suite!(t_bms_o8_3, BTreeMap<String, O8<3>>);
sj_suite!(t_hms_o8_3, HashMap<String, O8<3>>);
sj_suite!(t_bmu_o8_3, BTreeMap<u64, O8<3>>);
sj_suite!(t_arr2_o8_3, [O8<3>; 2]);
sj_suite!(t_vec_o8_4, Vec<O8<4>>);
sj_suite!(t_vdq_o8_4, VecDeque<O8<4>>);
sj_suite!(t_opt_o8_4, Option<O8<4>>);
sj_suite!(t_box_o8_4, Box<O8<4>>);
sj_suite!(t_bms_o8_4, BTreeMap<String, O8<4>>);
sj_suite!(t_hms_o8_4, HashMap<String, O8<4>>);
sj_suite!(t_bmu_o8_4, BTreeMap<u64, O8<4>>);
sj_suite!(t_arr2_o8_4, [O8<4>; 2]);
sj_suite!(t_vec_o8_5, Vec<O8<5>>);
sj_suite!(t_vdq_o8_5, VecDeque<O8<5>>);
sj_suite!(t_opt_o8_5, Option<O8<5>>);
sj_suite!(t_box_o8_5, Box<O8<5>>);
sj_suite!(t_bms_o8_5, BTreeMap<String, O8<5>>);
sj_suite!(t_hms_o8_5, HashMap<String, O8<5>>);
sj_suite!(t_bmu_o8_5, BTreeMap<u64, O8<5>>);
sj_suite!(t_arr2_o8_5, [O8<5>; 2]);
sj_suite!(t_vec_o8_6, Vec<O8<6>>);
sj_suite!(t_vdq_o8_6, VecDeque<O8<6>>);
sj_suite!(t_opt_o8_6, Option<O8<6>>);
sj_suite!(t_box_o8_6, Box<O8<6>>);
sj_suite!(t_bms_o8_6, BTreeMap<String, O8<6>>);
sj_suite!(t_hms_o8_6, HashMap<String, O8<6>>);
sj_suite!(t_bmu_o8_6, BTreeMap<u64, O8<6>>);
sj_suite!(t_arr2_o8_6, [O8<6>; 2]);
sj_suite!(t_vec_o8_7, Vec<O8<7>>);
sj_suite!(t_vdq_o8_7, VecDeque<O8<7>>);
sj_suite!(t_opt_o8_7, Option<O8<7>>);
sj_suite!(t_box_o8_7, Box<O8<7>>);
sj_suite!(t_bms_o8_7, BTreeMap<String, O8<7>>);
sj_suite!(t_hms_o8_7, HashMap<String, O8<7>>);
sj_suite!(t_bmu_o8_7, BTreeMap<u64, O8<7>>);
sj_suite!(t_arr2_o8_7, [O8<7>; 2]);
sj_suite!(t_vec_o8_8, Vec<O8<8>>);
sj_suite!(t_vdq_o8_8, VecDeque<O8<8>>);
sj_suite!(t_opt_o8_8, Option<O8<8>>);
sj_suite!(t_box_o8_8, Box<O8<8>>);
sj_suite!(t_bms_o8_8, BTreeMap<String, O8<8>>);
sj_suite!(t_hms_o8_8, HashMap<String, O8<8>>);
sj_suite!(t_bmu_o8_8, BTreeMap<u64, O8<8>>);
sj_suite!(t_arr2_o8_8, [O8<8>; 2]);
sj_suite!(t_vec_o8_9, Vec<O8<9>>);
sj_suite!(t_vdq_o8_9, VecDeque<O8<9>>);
sj_suite!(t_opt_o8_9, Option<O8<9>>);
sj_suite!(t_box_o8_9, Box<O8<9>>);
sj_suite!(t_bms_o8_9, BTreeMap<String, O8<9>>);
sj_suite!(t_hms_o8_9, HashMap<String, O8<9>>);
sj_suite!(t_bmu_o8_9, BTreeMap<u64, O8<9>>);
sj_suite!(t_arr2_o8_9, [O8<9>; 2]);
sj_suite!(t_vec_o8_10, Vec<O8<10>>);
sj_suite!(t_vdq_o8_10, VecDeque<O8<10>>);
sj_suite!(t_opt_o8_10, Option<O8<10>>);
sj_suite!(t_box_o8_10, Box<O8<10>>);
sj_suite!(t_bms_o8_10, BTreeMap<String, O8<10>>);
sj_suite!(t_hms_o8_10, HashMap<String, O8<10>>);
sj_suite!(t_bmu_o8_10, BTreeMap<u64, O8<10>>);
sj_suite!(t_arr2_o8_10, [O8<10>; 2]);
sj_suite!(t_vec_o8_11, Vec<O8<11>>);
sj_suite!(t_vdq_o8_11, VecDeque<O8<11>>);
sj_suite!(t_opt_o8_11, Option<O8<11>>);
sj_suite!(t_box_o8_11, Box<O8<11>>);
sj_suite!(t_bms_o8_11, BTreeMap<String, O8<11>>);
sj_suite!(t_hms_o8_11, HashMap<String, O8<11>>);
sj_suite!(t_bmu_o8_11, BTreeMap<u64, O8<11>>);
sj_suite!(t_arr2_o8_11, [O8<11>; 2]);
sj_suite!(t_vec_o8_12, Vec<O8<12>>);
sj_suite!(t_vdq_o8_12, VecDeque<O8<12>>);
sj_suite!(t_opt_o8_12, Option<O8<12>>);
sj_suite!(t_box_o8_12, Box<O8<12>>);
sj_suite!(t_bms_o8_12, BTreeMap<String, O8<12>>);
sj_suite!(t_hms_o8_12, HashMap<String, O8<12>>);
sj_suite!(t_bmu_o8_12, BTreeMap<u64, O8<12>>);
sj_suite!(t_arr2_o8_12, [O8<12>; 2]);
sj_suite!(t_vec_o8_14, Vec<O8<14>>);
sj_suite!(t_vdq_o8_14, VecDeque<O8<14>>);
sj_suite!(t_opt_o8_14, Option<O8<14>>);
sj_suite!(t_box_o8_14, Box<O8<14>>);
sj_suite!(t_bms_o8_14, BTreeMap<String, O8<14>>);
sj_suite!(t_hms_o8_14, HashMap<String, O8<14>>);
sj_suite!(t_bmu_o8_14, BTreeMap<u64, O8<14>>);
sj_suite!(t_arr2_o8_14, [O8<14>; 2]);
sj_suite!(t_vec_o8_16, Vec<O8<16>>);
sj_suite!(t_vdq_o8_16, VecDeque<O8<16>>);
sj_suite!(t_opt_o8_16, Option<O8<16>>);
sj_suite!(t_box_o8_16, Box<O8<16>>);
sj_suite!(t_bms_o8_16, BTreeMap<String, O8<16>>);
sj_suite!(t_hms_o8_16, HashMap<String, O8<16>>);
sj_suite!(t_bmu_o8_16, BTreeMap<u64, O8<16>>);
sj_suite!(t_arr2_o8_16, [O8<16>; 2]);
sj_suite!(t_vec_o8_20, Vec<O8<20>>);
sj_suite!(t_vdq_o8_20, VecDeque<O8<20>>);
sj_suite!(t_opt_o8_20, Option<O8<20>>);
sj_suite!(t_box_o8_20, Box<O8<20>>);
sj_suite!(t_bms_o8_20, BTreeMap<String, O8<20>>);
sj_suite!(t_hms_o8_20, HashMap<String, O8<20>>);
sj_suite!(t_bmu_o8_20, BTreeMap<u64, O8<20>>);
sj_suite!(t_arr2_o8_20, [O8<20>; 2]);
sj_suite!(t_vec_o8_24, Vec<O8<24>>);
sj_suite!(t_vdq_o8_24, VecDeque<O8<24>>);
sj_suite!(t_opt_o8_24, Option<O8<24>>);
sj_suite!(t_box_o8_24, Box<O8<24>>);
sj_suite!(t_bms_o8_24, BTreeMap<String, O8<24>>);
sj_suite!(t_hms_o8_24, HashMap<String, O8<24>>);
sj_suite!(t_bmu_o8_24, BTreeMap<u64, O8<24>>);
sj_suite!(t_arr2_o8_24, [O8<24>; 2]);
sj_suite!(t_vec_o8_32, Vec<O8<32>>);
sj_suite!(t_vdq_o8_32, VecDeque<O8<32>>);
sj_suite!(t_opt_o8_32, Option<O8<32>>);
sj_suite!(t_box_o8_32, Box<O8<32>>);
sj_suite!(t_bms_o8_32, BTreeMap<String, O8<32>>);
sj_suite!(t_hms_o8_32, HashMap<String, O8<32>>);
sj_suite!(t_bmu_o8_32, BTreeMap<u64, O8<32>>);
sj_suite!(t_arr2_o8_32, [O8<32>; 2]);
sj_suite!(t_vec_o4_1, Vec<O4<1>>);
sj_suite!(t_vdq_o4_1, VecDeque<O4<1>>);
sj_suite!(t_opt_o4_1, Option<O4<1>>);
sj_suite!(t_box_o4_1, Box<O4<1>>);
sj_suite!(t_bms_o4_1, BTreeMap<String, O4<1>>);
sj_suite!(t_hms_o4_1, HashMap<String, O4<1>>);
sj_suite!(t_bmu_o4_1, BTreeMap<u64, O4<1>>);
sj_suite!(t_arr2_o4_1, [O4<1>; 2]);
sj_suite!(t_vec_o4_3, Vec<O4<3>>);
sj_suite!(t_vdq_o4_3, VecDeque<O4<3>>);
sj_suite!(t_opt_o4_3, Option<O4<3>>);
sj_suite!(t_box_o4_3, Box<O4<3>>);
sj_suite!(t_bms_o4_3, BTreeMap<String, O4<3>>);
sj_suite!(t_hms_o4_3, HashMap<String, O4<3>>);
sj_suite!(t_bmu_o4_3, BTreeMap<u64, O4<3>>);
sj_suite!(t_arr2_o4_3, [O4<3>; 2]);
sj_suite!(t_vec_o4_5, Vec<O4<5>>);
sj_suite!(t_vdq_o4_5, VecDeque<O4<5>>);
sj_suite!(t_opt_o4_5, Option<O4<5>>);
sj_suite!(t_box_o4_5, Box<O4<5>>);
sj_suite!(t_bms_o4_5, BTreeMap<String, O4<5>>);
sj_suite!(t_hms_o4_5, HashMap<String, O4<5>>);
sj_suite!(t_bmu_o4_5, BTreeMap<u64, O4<5>>);
sj_suite!(t_arr2_o4_5, [O4<5>; 2]);
sj_suite!(t_vec_o4_7, Vec<O4<7>>);
sj_suite!(t_vdq_o4_7, VecDeque<O4<7>>);
sj_suite!(t_opt_o4_7, Option<O4<7>>);
sj_suite!(t_box_o4_7, Box<O4<7>>);
sj_suite!(t_bms_o4_7, BTreeMap<String, O4<7>>);
sj_suite!(t_hms_o4_7, HashMap<String, O4<7>>);
sj_suite!(t_bmu_o4_7, BTreeMap<u64, O4<7>>);
sj_suite!(t_arr2_o4_7, [O4<7>; 2]);
sj_suite!(t_vec_o1_1, Vec<O1<1>>);
sj_suite!(t_vdq_o1_1, VecDeque<O1<1>>);
sj_suite!(t_opt_o1_1, Option<O1<1>>);
sj_suite!(t_box_o1_1, Box<O1<1>>);
sj_suite!(t_bms_o1_1, BTreeMap<String, O1<1>>);
sj_suite!(t_hms_o1_1, HashMap<String, O1<1>>);
sj_suite!(t_bmu_o1_1, BTreeMap<u64, O1<1>>);
sj_suite!(t_arr2_o1_1, [O1<1>; 2]);
sj_suite!(t_vec_o1_2, Vec<O1<2>>);
sj_suite!(t_vdq_o1_2, VecDeque<O1<2>>);
sj_suite!(t_opt_o1_2, Option<O1<2>>);
sj_suite!(t_box_o1_2, Box<O1<2>>);
sj_suite!(t_bms_o1_2, BTreeMap<String, O1<2>>);
sj_suite!(t_hms_o1_2, HashMap<String, O1<2>>);
sj_suite!(t_bmu_o1_2, BTreeMap<u64, O1<2>>);
sj_suite!(t_arr2_o1_2, [O1<2>; 2]);
sj_suite!(t_vec_o1_3, Vec<O1<3>>);
sj_suite!(t_vdq_o1_3, VecDeque<O1<3>>);
sj_suite!(t_opt_o1_3, Option<O1<3>>);
sj_suite!(t_box_o1_3, Box<O1<3>>);
sj_suite!(t_bms_o1_3, BTreeMap<String, O1<3>>);
sj_suite!(t_hms_o1_3, HashMap<String, O1<3>>);
sj_suite!(t_bmu_o1_3, BTreeMap<u64, O1<3>>);
sj_suite!(t_arr2_o1_3, [O1<3>; 2]);
sj_suite!(t_vec_o16_1, Vec<O16<1>>);
sj_suite!(t_vdq_o16_1, VecDeque<O16<1>>);
sj_suite!(t_opt_o16_1, Option<O16<1>>);
sj_suite!(t_box_o16_1, Box<O16<1>>);
sj_suite!(t_bms_o16_1, BTreeMap<String, O16<1>>);
sj_suite!(t_hms_o16_1, HashMap<String, O16<1>>);
sj_suite!(t_bmu_o16_1, BTreeMap<u64, O16<1>>);
sj_suite!(t_arr2_o16_1, [O16<1>; 2]);
sj_suite!(t_vec_o16_2, Vec<O16<2>>);
sj_suite!(t_vdq_o16_2, VecDeque<O16<2>>);
sj_suite!(t_opt_o16_2, Option<O16<2>>);
sj_suite!(t_box_o16_2, Box<O16<2>>);
sj_suite!(t_bms_o16_2, BTreeMap<String, O16<2>>);
sj_suite!(t_hms_o16_2, HashMap<String, O16<2>>);
sj_suite!(t_bmu_o16_2, BTreeMap<u64, O16<2>>);
sj_suite!(t_arr2_o16_2, [O16<2>; 2]);
sj_suite!(t_vec_o16_3, Vec<O16<3>>);
sj_suite!(t_vdq_o16_3, VecDeque<O16<3>>);
sj_suite!(t_opt_o16_3, Option<O16<3>>);
sj_suite!(t_box_o16_3, Box<O16<3>>);
sj_suite!(t_bms_o16_3, BTreeMap<String, O16<3>>);
sj_suite!(t_hms_o16_3, HashMap<String, O16<3>>);
sj_suite!(t_bmu_o16_3, BTreeMap<u64, O16<3>>);
sj_suite!(t_arr2_o16_3, [O16<3>; 2]);
sj_suite!(t_vec_o16_4, Vec<O16<4>>);
sj_suite!(t_vdq_o16_4, VecDeque<O16<4>>);
sj_suite!(t_opt_o16_4, Option<O16<4>>);
sj_suite!(t_box_o16_4, Box<O16<4>>);
sj_suite!(t_bms_o16_4, BTreeMap<String, O16<4>>);
sj_suite!(t_hms_o16_4, HashMap<String, O16<4>>);
sj_suite!(t_bmu_o16_4, BTreeMap<u64, O16<4>>);
sj_suite!(t_arr2_o16_4, [O16<4>; 2]);

pub fn exercise_all(b: &[u8], s: &str) -> usize {
    let mut n = reserve_mix(b.len());
    n += t_u64::run(b, s);
    n += t_u32::run(b, s);
    n += t_u16::run(b, s);
    n += t_u8::run(b, s);
    n += t_i64::run(b, s);
    n += t_i32::run(b, s);
    n += t_usize::run(b, s);
    n += t_bool::run(b, s);
    n += t_f64::run(b, s);
    n += t_f32::run(b, s);
    n += t_u128::run(b, s);
    n += t_i128::run(b, s);
    n += t_string::run(b, s);
    n += t_opt_u64::run(b, s);
    n += t_opt_u32::run(b, s);
    n += t_opt_bool::run(b, s);
    n += t_opt_f64::run(b, s);
    n += t_opt_string::run(b, s);
    n += t_vec_u64::run(b, s);
    n += t_vec_u8::run(b, s);
    n += t_vec_string::run(b, s);
    n += t_vec_u32::run(b, s);
    n += t_vec_f64::run(b, s);
    n += t_vec_bool::run(b, s);
    n += t_vec_tu64::run(b, s);
    n += t_tu64::run(b, s);
    n += t_arr_u8_32::run(b, s);
    n += t_arr_u8_20::run(b, s);
    n += t_btree_s_u64::run(b, s);
    n += t_btree_u64_u64::run(b, s);
    n += t_hmap_s_s::run(b, s);
    n += t_hset_u64::run(b, s);
    n += t_bset_u64::run(b, s);
    n += t_value::run(b, s);
    n += t_char::run(b, s);
    n += t_unit::run(b, s);
    n += t_disp::run(b, s);
    n += t_opaque::run(b, s);
    n += t_opt_opaque::run(b, s);
    n += t_vec_opaque::run(b, s);
    n += t_box_opaque::run(b, s);
    n += t_vec_o8_1::run(b, s);
    n += t_vdq_o8_1::run(b, s);
    n += t_opt_o8_1::run(b, s);
    n += t_box_o8_1::run(b, s);
    n += t_bms_o8_1::run(b, s);
    n += t_hms_o8_1::run(b, s);
    n += t_bmu_o8_1::run(b, s);
    n += t_arr2_o8_1::run(b, s);
    n += t_vec_o8_2::run(b, s);
    n += t_vdq_o8_2::run(b, s);
    n += t_opt_o8_2::run(b, s);
    n += t_box_o8_2::run(b, s);
    n += t_bms_o8_2::run(b, s);
    n += t_hms_o8_2::run(b, s);
    n += t_bmu_o8_2::run(b, s);
    n += t_arr2_o8_2::run(b, s);
    n += t_vec_o8_3::run(b, s);
    n += t_vdq_o8_3::run(b, s);
    n += t_opt_o8_3::run(b, s);
    n += t_box_o8_3::run(b, s);
    n += t_bms_o8_3::run(b, s);
    n += t_hms_o8_3::run(b, s);
    n += t_bmu_o8_3::run(b, s);
    n += t_arr2_o8_3::run(b, s);
    n += t_vec_o8_4::run(b, s);
    n += t_vdq_o8_4::run(b, s);
    n += t_opt_o8_4::run(b, s);
    n += t_box_o8_4::run(b, s);
    n += t_bms_o8_4::run(b, s);
    n += t_hms_o8_4::run(b, s);
    n += t_bmu_o8_4::run(b, s);
    n += t_arr2_o8_4::run(b, s);
    n += t_vec_o8_5::run(b, s);
    n += t_vdq_o8_5::run(b, s);
    n += t_opt_o8_5::run(b, s);
    n += t_box_o8_5::run(b, s);
    n += t_bms_o8_5::run(b, s);
    n += t_hms_o8_5::run(b, s);
    n += t_bmu_o8_5::run(b, s);
    n += t_arr2_o8_5::run(b, s);
    n += t_vec_o8_6::run(b, s);
    n += t_vdq_o8_6::run(b, s);
    n += t_opt_o8_6::run(b, s);
    n += t_box_o8_6::run(b, s);
    n += t_bms_o8_6::run(b, s);
    n += t_hms_o8_6::run(b, s);
    n += t_bmu_o8_6::run(b, s);
    n += t_arr2_o8_6::run(b, s);
    n += t_vec_o8_7::run(b, s);
    n += t_vdq_o8_7::run(b, s);
    n += t_opt_o8_7::run(b, s);
    n += t_box_o8_7::run(b, s);
    n += t_bms_o8_7::run(b, s);
    n += t_hms_o8_7::run(b, s);
    n += t_bmu_o8_7::run(b, s);
    n += t_arr2_o8_7::run(b, s);
    n += t_vec_o8_8::run(b, s);
    n += t_vdq_o8_8::run(b, s);
    n += t_opt_o8_8::run(b, s);
    n += t_box_o8_8::run(b, s);
    n += t_bms_o8_8::run(b, s);
    n += t_hms_o8_8::run(b, s);
    n += t_bmu_o8_8::run(b, s);
    n += t_arr2_o8_8::run(b, s);
    n += t_vec_o8_9::run(b, s);
    n += t_vdq_o8_9::run(b, s);
    n += t_opt_o8_9::run(b, s);
    n += t_box_o8_9::run(b, s);
    n += t_bms_o8_9::run(b, s);
    n += t_hms_o8_9::run(b, s);
    n += t_bmu_o8_9::run(b, s);
    n += t_arr2_o8_9::run(b, s);
    n += t_vec_o8_10::run(b, s);
    n += t_vdq_o8_10::run(b, s);
    n += t_opt_o8_10::run(b, s);
    n += t_box_o8_10::run(b, s);
    n += t_bms_o8_10::run(b, s);
    n += t_hms_o8_10::run(b, s);
    n += t_bmu_o8_10::run(b, s);
    n += t_arr2_o8_10::run(b, s);
    n += t_vec_o8_11::run(b, s);
    n += t_vdq_o8_11::run(b, s);
    n += t_opt_o8_11::run(b, s);
    n += t_box_o8_11::run(b, s);
    n += t_bms_o8_11::run(b, s);
    n += t_hms_o8_11::run(b, s);
    n += t_bmu_o8_11::run(b, s);
    n += t_arr2_o8_11::run(b, s);
    n += t_vec_o8_12::run(b, s);
    n += t_vdq_o8_12::run(b, s);
    n += t_opt_o8_12::run(b, s);
    n += t_box_o8_12::run(b, s);
    n += t_bms_o8_12::run(b, s);
    n += t_hms_o8_12::run(b, s);
    n += t_bmu_o8_12::run(b, s);
    n += t_arr2_o8_12::run(b, s);
    n += t_vec_o8_14::run(b, s);
    n += t_vdq_o8_14::run(b, s);
    n += t_opt_o8_14::run(b, s);
    n += t_box_o8_14::run(b, s);
    n += t_bms_o8_14::run(b, s);
    n += t_hms_o8_14::run(b, s);
    n += t_bmu_o8_14::run(b, s);
    n += t_arr2_o8_14::run(b, s);
    n += t_vec_o8_16::run(b, s);
    n += t_vdq_o8_16::run(b, s);
    n += t_opt_o8_16::run(b, s);
    n += t_box_o8_16::run(b, s);
    n += t_bms_o8_16::run(b, s);
    n += t_hms_o8_16::run(b, s);
    n += t_bmu_o8_16::run(b, s);
    n += t_arr2_o8_16::run(b, s);
    n += t_vec_o8_20::run(b, s);
    n += t_vdq_o8_20::run(b, s);
    n += t_opt_o8_20::run(b, s);
    n += t_box_o8_20::run(b, s);
    n += t_bms_o8_20::run(b, s);
    n += t_hms_o8_20::run(b, s);
    n += t_bmu_o8_20::run(b, s);
    n += t_arr2_o8_20::run(b, s);
    n += t_vec_o8_24::run(b, s);
    n += t_vdq_o8_24::run(b, s);
    n += t_opt_o8_24::run(b, s);
    n += t_box_o8_24::run(b, s);
    n += t_bms_o8_24::run(b, s);
    n += t_hms_o8_24::run(b, s);
    n += t_bmu_o8_24::run(b, s);
    n += t_arr2_o8_24::run(b, s);
    n += t_vec_o8_32::run(b, s);
    n += t_vdq_o8_32::run(b, s);
    n += t_opt_o8_32::run(b, s);
    n += t_box_o8_32::run(b, s);
    n += t_bms_o8_32::run(b, s);
    n += t_hms_o8_32::run(b, s);
    n += t_bmu_o8_32::run(b, s);
    n += t_arr2_o8_32::run(b, s);
    n += t_vec_o4_1::run(b, s);
    n += t_vdq_o4_1::run(b, s);
    n += t_opt_o4_1::run(b, s);
    n += t_box_o4_1::run(b, s);
    n += t_bms_o4_1::run(b, s);
    n += t_hms_o4_1::run(b, s);
    n += t_bmu_o4_1::run(b, s);
    n += t_arr2_o4_1::run(b, s);
    n += t_vec_o4_3::run(b, s);
    n += t_vdq_o4_3::run(b, s);
    n += t_opt_o4_3::run(b, s);
    n += t_box_o4_3::run(b, s);
    n += t_bms_o4_3::run(b, s);
    n += t_hms_o4_3::run(b, s);
    n += t_bmu_o4_3::run(b, s);
    n += t_arr2_o4_3::run(b, s);
    n += t_vec_o4_5::run(b, s);
    n += t_vdq_o4_5::run(b, s);
    n += t_opt_o4_5::run(b, s);
    n += t_box_o4_5::run(b, s);
    n += t_bms_o4_5::run(b, s);
    n += t_hms_o4_5::run(b, s);
    n += t_bmu_o4_5::run(b, s);
    n += t_arr2_o4_5::run(b, s);
    n += t_vec_o4_7::run(b, s);
    n += t_vdq_o4_7::run(b, s);
    n += t_opt_o4_7::run(b, s);
    n += t_box_o4_7::run(b, s);
    n += t_bms_o4_7::run(b, s);
    n += t_hms_o4_7::run(b, s);
    n += t_bmu_o4_7::run(b, s);
    n += t_arr2_o4_7::run(b, s);
    n += t_vec_o1_1::run(b, s);
    n += t_vdq_o1_1::run(b, s);
    n += t_opt_o1_1::run(b, s);
    n += t_box_o1_1::run(b, s);
    n += t_bms_o1_1::run(b, s);
    n += t_hms_o1_1::run(b, s);
    n += t_bmu_o1_1::run(b, s);
    n += t_arr2_o1_1::run(b, s);
    n += t_vec_o1_2::run(b, s);
    n += t_vdq_o1_2::run(b, s);
    n += t_opt_o1_2::run(b, s);
    n += t_box_o1_2::run(b, s);
    n += t_bms_o1_2::run(b, s);
    n += t_hms_o1_2::run(b, s);
    n += t_bmu_o1_2::run(b, s);
    n += t_arr2_o1_2::run(b, s);
    n += t_vec_o1_3::run(b, s);
    n += t_vdq_o1_3::run(b, s);
    n += t_opt_o1_3::run(b, s);
    n += t_box_o1_3::run(b, s);
    n += t_bms_o1_3::run(b, s);
    n += t_hms_o1_3::run(b, s);
    n += t_bmu_o1_3::run(b, s);
    n += t_arr2_o1_3::run(b, s);
    n += t_vec_o16_1::run(b, s);
    n += t_vdq_o16_1::run(b, s);
    n += t_opt_o16_1::run(b, s);
    n += t_box_o16_1::run(b, s);
    n += t_bms_o16_1::run(b, s);
    n += t_hms_o16_1::run(b, s);
    n += t_bmu_o16_1::run(b, s);
    n += t_arr2_o16_1::run(b, s);
    n += t_vec_o16_2::run(b, s);
    n += t_vdq_o16_2::run(b, s);
    n += t_opt_o16_2::run(b, s);
    n += t_box_o16_2::run(b, s);
    n += t_bms_o16_2::run(b, s);
    n += t_hms_o16_2::run(b, s);
    n += t_bmu_o16_2::run(b, s);
    n += t_arr2_o16_2::run(b, s);
    n += t_vec_o16_3::run(b, s);
    n += t_vdq_o16_3::run(b, s);
    n += t_opt_o16_3::run(b, s);
    n += t_box_o16_3::run(b, s);
    n += t_bms_o16_3::run(b, s);
    n += t_hms_o16_3::run(b, s);
    n += t_bmu_o16_3::run(b, s);
    n += t_arr2_o16_3::run(b, s);
    n += t_vec_o16_4::run(b, s);
    n += t_vdq_o16_4::run(b, s);
    n += t_opt_o16_4::run(b, s);
    n += t_box_o16_4::run(b, s);
    n += t_bms_o16_4::run(b, s);
    n += t_hms_o16_4::run(b, s);
    n += t_bmu_o16_4::run(b, s);
    n += t_arr2_o16_4::run(b, s);
    n += zoo::run_all(b, s);
    black_box(n)
}
