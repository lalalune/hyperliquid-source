#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use indexmap::{IndexMap, IndexSet};
use serde::de::{self, Deserializer, Error as DeError, IgnoredAny, Visitor};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::num::NonZeroU32;
use std::sync::Arc;

// Natural non-inlined Deserialize element types (Copy & Drop across common Hyperliquid layouts).
// Defining `Visitor` inside `Deserialize::deserialize` WITHOUT `#[inline(never)]` keeps
// `<T as Deserialize>::deserialize` as a LOCAL `e8` call inside `VecVisitor` / `MapVisitor` /
// `TupleVisitor` / `ArrayVisitor` / `OptionVisitor` — matching node #115's real container ABI!
macro_rules! def_opaque_copy {
    ($name:ident, $words:literal) => {
        #[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq, Hash)]
        #[repr(C)]
        pub struct $name(pub [u64; $words]);
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("oc") }
                    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$name, A::Error> {
                        let mut out = [0u64; $words];
                        for slot in &mut out {
                            *slot = seq.next_element::<u64>()?.unwrap_or(0);
                        }
                        if core::hint::black_box(out[0]) == 0xdead_beef_cafe_babe {
                            return Err(A::Error::custom(format_args!("bad {}", out[0])));
                        }
                        Ok($name(out))
                    }
                    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$name, A::Error> {
                        let mut out = [0u64; $words];
                        let mut idx = 0usize;
                        while let Some((_k, v)) = map.next_entry::<String, u64>()? {
                            if idx < $words { out[idx] = v; idx += 1; }
                        }
                        Ok($name(out))
                    }
                }
                deserializer.deserialize_struct(stringify!($name), &["a", "b"], V)
            }
        }
    };
}

macro_rules! def_opaque_drop {
    ($name:ident, $words:literal) => {
        #[derive(Clone, Ord, PartialOrd, Eq, PartialEq, Hash)]
        #[repr(C)]
        pub struct $name { pub s: String, pub p: [u64; $words] }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("od") }
                    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$name, A::Error> {
                        let s = seq.next_element::<String>()?.unwrap_or_default();
                        let mut p = [0u64; $words];
                        for slot in &mut p {
                            *slot = seq.next_element::<u64>()?.unwrap_or(0);
                        }
                        if core::hint::black_box(s.len()) == 0x7fff_ffff {
                            return Err(A::Error::custom(format_args!("bad {}", s.len())));
                        }
                        Ok($name { s, p })
                    }
                    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$name, A::Error> {
                        let mut s = String::new();
                        let mut p = [0u64; $words];
                        let mut idx = 0usize;
                        while let Some((k, v)) = map.next_entry::<String, u64>()? {
                            if idx == 0 { s = k; }
                            if idx < $words { p[idx] = v; idx += 1; }
                        }
                        Ok($name { s, p })
                    }
                }
                deserializer.deserialize_struct(stringify!($name), &["s", "p"], V)
            }
        }
    };
}

def_opaque_copy!(Oc8, 1);
def_opaque_copy!(Oc16, 2);
def_opaque_copy!(Oc24, 3);
def_opaque_copy!(Oc32, 4);
def_opaque_copy!(Oc40, 5);
def_opaque_copy!(Oc48, 6);
def_opaque_copy!(Oc64, 8);
def_opaque_copy!(Oc80, 10);
def_opaque_copy!(Oc96, 12);
def_opaque_copy!(Oc128, 16);

def_opaque_drop!(Od24, 0);
def_opaque_drop!(Od32, 1);
def_opaque_drop!(Od40, 2);
def_opaque_drop!(Od48, 3);
def_opaque_drop!(Od56, 4);
def_opaque_drop!(Od64, 5);
def_opaque_drop!(Od80, 7);
def_opaque_drop!(Od96, 9);
def_opaque_drop!(Od128, 13);

#[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq, Hash, Deserialize)]
#[repr(C)]
pub struct OcBool24 { pub a: u64, pub b: u64, pub c: bool }

#[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq, Hash, Deserialize)]
#[repr(C)]
pub struct OcNz16 { pub a: u64, pub n: NonZeroU32 }

#[derive(Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Deserialize)]
#[repr(C)]
pub struct OdOpt32 { pub o: Option<String>, pub a: u64 }

// Multi-caller wrapper: prevents single-caller inlining of `rmp_serde::decode::Deserializer::any_inner`
// for standard serde_core container/tuple/array/option/map/set Visitors!
#[inline(never)]
fn de_twice<T: for<'de> Deserialize<'de>>(buf: &[u8]) {
    let _ = core::hint::black_box(rmp_serde::from_slice::<T>(buf));
    let mut de = rmp_serde::Deserializer::from_read_ref(buf);
    let _ = core::hint::black_box(T::deserialize(&mut de));
}

macro_rules! ex_vec_family {
    ($T:ty, $buf:ident) => {{
        de_twice::<Vec<$T>>($buf);
        de_twice::<VecDeque<$T>>($buf);
        de_twice::<Option<$T>>($buf);
        de_twice::<Box<$T>>($buf);
        de_twice::<Arc<$T>>($buf);
        de_twice::<[$T; 2]>($buf);
        de_twice::<[$T; 3]>($buf);
        de_twice::<[$T; 4]>($buf);
        de_twice::<(u64, $T)>($buf);
        de_twice::<(String, $T)>($buf);
        de_twice::<(u64, u64, $T)>($buf);
        de_twice::<BTreeMap<u64, $T>>($buf);
        de_twice::<BTreeMap<String, $T>>($buf);
        de_twice::<HashMap<u64, $T>>($buf);
        de_twice::<HashMap<String, $T>>($buf);
        de_twice::<IndexMap<u64, $T>>($buf);
        de_twice::<IndexMap<String, $T>>($buf);
    }};
}

macro_rules! ex_set_and_key {
    ($K:ty, $buf:ident) => {{
        de_twice::<BTreeSet<$K>>($buf);
        de_twice::<HashSet<$K>>($buf);
        de_twice::<IndexSet<$K>>($buf);
        de_twice::<BTreeMap<$K, u64>>($buf);
        de_twice::<BTreeMap<$K, Od32>>($buf);
        de_twice::<BTreeMap<$K, Oc32>>($buf);
        de_twice::<HashMap<$K, u64>>($buf);
        de_twice::<HashMap<$K, Od32>>($buf);
        de_twice::<IndexMap<$K, u64>>($buf);
        de_twice::<IndexMap<$K, Od32>>($buf);
    }};
}

#[inline(never)]
pub fn exercise_all(buf: &[u8]) {
    // Primitives, fixed byte arrays, IgnoredAny, nested tuples & containers
    de_twice::<()>(buf);
    de_twice::<bool>(buf);
    de_twice::<u8>(buf);
    de_twice::<u16>(buf);
    de_twice::<u32>(buf);
    de_twice::<u64>(buf);
    de_twice::<u128>(buf);
    de_twice::<i8>(buf);
    de_twice::<i16>(buf);
    de_twice::<i32>(buf);
    de_twice::<i64>(buf);
    de_twice::<i128>(buf);
    de_twice::<f32>(buf);
    de_twice::<f64>(buf);
    de_twice::<char>(buf);
    de_twice::<String>(buf);
    de_twice::<IgnoredAny>(buf);
    de_twice::<[u8; 4]>(buf);
    de_twice::<[u8; 8]>(buf);
    de_twice::<[u8; 16]>(buf);
    de_twice::<[u8; 20]>(buf);
    de_twice::<[u8; 32]>(buf);
    de_twice::<[u64; 8]>(buf);
    de_twice::<Vec<u8>>(buf);
    de_twice::<Vec<u16>>(buf);
    de_twice::<Vec<u32>>(buf);
    de_twice::<Vec<u64>>(buf);
    de_twice::<Vec<u128>>(buf);
    de_twice::<Vec<i64>>(buf);
    de_twice::<Vec<f64>>(buf);
    de_twice::<Vec<bool>>(buf);
    de_twice::<Vec<String>>(buf);
    de_twice::<Vec<[u8; 20]>>(buf);
    de_twice::<Vec<[u8; 32]>>(buf);
    de_twice::<Vec<(u64, u64)>>(buf);
    de_twice::<Vec<(String, u64)>>(buf);
    de_twice::<Vec<(u64, String)>>(buf);
    de_twice::<Vec<Option<u64>>>(buf);
    de_twice::<Vec<Option<String>>>(buf);
    de_twice::<Vec<Vec<u8>>>(buf);
    de_twice::<Vec<Vec<u64>>>(buf);

    ex_vec_family!(u64, buf);
    ex_vec_family!(u128, buf);
    ex_vec_family!(String, buf);
    ex_vec_family!([u8; 20], buf);
    ex_vec_family!([u8; 32], buf);
    ex_vec_family!(Oc8, buf);
    ex_vec_family!(Oc16, buf);
    ex_vec_family!(Oc24, buf);
    ex_vec_family!(Oc32, buf);
    ex_vec_family!(Oc40, buf);
    ex_vec_family!(Oc48, buf);
    ex_vec_family!(Oc64, buf);
    ex_vec_family!(Oc80, buf);
    ex_vec_family!(Oc96, buf);
    ex_vec_family!(Oc128, buf);
    ex_vec_family!(OcBool24, buf);
    ex_vec_family!(OcNz16, buf);
    ex_vec_family!(Od24, buf);
    ex_vec_family!(Od32, buf);
    ex_vec_family!(Od40, buf);
    ex_vec_family!(Od48, buf);
    ex_vec_family!(Od56, buf);
    ex_vec_family!(Od64, buf);
    ex_vec_family!(Od80, buf);
    ex_vec_family!(Od96, buf);
    ex_vec_family!(Od128, buf);
    ex_vec_family!(OdOpt32, buf);

    ex_set_and_key!(u32, buf);
    ex_set_and_key!(u64, buf);
    ex_set_and_key!(u128, buf);
    ex_set_and_key!(String, buf);
    ex_set_and_key!([u8; 20], buf);
    ex_set_and_key!([u8; 32], buf);
    ex_set_and_key!(Oc16, buf);
    ex_set_and_key!(Oc24, buf);
    ex_set_and_key!(Oc32, buf);
    ex_set_and_key!(Od24, buf);
    ex_set_and_key!(Od32, buf);
    ex_set_and_key!((u64, u64), buf);
}
