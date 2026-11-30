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

