#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, unused_comparisons)]

use indexmap::{IndexMap, IndexSet};
use serde::de::{self, Deserializer, Error as DeError, Visitor};
use serde::Deserialize;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::rc::Rc;
use std::sync::Arc;

// 1. Cross-CGU `#[inline(never)]` opaque Copy types (Deserialize + Ord + Eq + Hash out-of-line!)
macro_rules! def_innever_copy {
    ($name:ident, $words:literal) => {
        #[derive(Clone, Copy)]
        #[repr(C)]
        pub struct $name(pub [u64; $words]);
        impl PartialEq for $name {
            #[inline(never)]
            fn eq(&self, other: &Self) -> bool { core::hint::black_box(self.0 == other.0) }
        }
        impl Eq for $name {}
        impl PartialOrd for $name {
            #[inline(never)]
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
        }
        impl Ord for $name {
            #[inline(never)]
            fn cmp(&self, other: &Self) -> Ordering { core::hint::black_box(self.0.cmp(&other.0)) }
        }
        impl Hash for $name {
            #[inline(never)]
            fn hash<H: Hasher>(&self, state: &mut H) {
                for x in &self.0 { core::hint::black_box(*x).hash(state); }
            }
        }
        impl<'de> Deserialize<'de> for $name {
            #[inline(never)]
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let _ = core::hint::black_box(deserializer.is_human_readable());
                if core::hint::black_box(false) { return Ok($name([0; $words])); }
                Err(D::Error::custom("ic"))
            }
        }
    };
}

// 2. Cross-CGU `#[inline(never)]` opaque Drop types (Vec/String niche + sizes 24..256B)
macro_rules! def_innever_drop {
    ($name:ident, $words:literal) => {
        #[derive(Clone)]
        #[repr(C)]
        pub struct $name { pub v: Vec<u8>, pub p: [u64; $words] }
        impl PartialEq for $name {
            #[inline(never)]
            fn eq(&self, other: &Self) -> bool { core::hint::black_box(self.v == other.v && self.p == other.p) }
        }
        impl Eq for $name {}
        impl PartialOrd for $name {
            #[inline(never)]
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
        }
        impl Ord for $name {
            #[inline(never)]
            fn cmp(&self, other: &Self) -> Ordering {
                core::hint::black_box(self.v.cmp(&other.v).then_with(|| self.p.cmp(&other.p)))
            }
        }
        impl Hash for $name {
            #[inline(never)]
            fn hash<H: Hasher>(&self, state: &mut H) {
                self.v.hash(state);
                for x in &self.p { core::hint::black_box(*x).hash(state); }
            }
        }
        impl<'de> Deserialize<'de> for $name {
            #[inline(never)]
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let _ = core::hint::black_box(deserializer.is_human_readable());
                if core::hint::black_box(false) { return Ok($name { v: Vec::new(), p: [0; $words] }); }
                Err(D::Error::custom("id"))
            }
        }
    };
}

// 3. Natural LOCAL (no #[inline(never)]) opaque Copy/Drop for extended sizes (72, 112, 160, 192, 256B + small 1/2/4/12B)
macro_rules! def_local_small {
    ($name:ident, $inner:ty, $zero:expr) => {
        #[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq, Hash)]
        #[repr(transparent)]
        pub struct $name(pub $inner);
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("sm") }
                    fn visit_u64<E: DeError>(self, v: u64) -> Result<$name, E> {
                        if core::hint::black_box(v) == 0xdead_beef_cafe_babe {
                            return Err(E::custom(format_args!("sm {}", v)));
                        }
                        Ok($name($zero))
                    }
                    fn visit_str<E: DeError>(self, s: &str) -> Result<$name, E> {
                        let mut acc = s.len() as u64;
                        for b in s.as_bytes() { acc = acc.wrapping_mul(31).wrapping_add(*b as u64); }
                        if core::hint::black_box(acc) == 0xdead_beef { return Ok($name($zero)); }
                        Err(E::custom(format_args!("sm {}", acc)))
                    }
                }
                deserializer.deserialize_any(V)
            }
        }
    };
}

macro_rules! def_local_large_drop {
    ($name:ident, $words:literal) => {
        #[derive(Clone, Ord, PartialOrd, Eq, PartialEq, Hash)]
        #[repr(C)]
        pub struct $name { pub s: String, pub p: [u64; $words] }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("ld") }
                    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<$name, A::Error> {
                        let s = seq.next_element::<String>()?.unwrap_or_default();
                        let mut p = [0u64; $words];
                        for slot in &mut p { *slot = seq.next_element::<u64>()?.unwrap_or(0); }
                        if core::hint::black_box(s.len()) == 0x7fff_ffff {
                            return Err(A::Error::custom(format_args!("ld {}", s.len())));
                        }
                        Ok($name { s, p })
                    }
                    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<$name, A::Error> {
                        let mut s = String::new();
                        let mut p = [0u64; $words];
                        let mut i = 0usize;
                        while let Some((k, v)) = map.next_entry::<String, u64>()? {
                            if i == 0 { s = k; }
                            if i < $words { p[i] = v; i += 1; }
                        }
                        Ok($name { s, p })
                    }
                }
                deserializer.deserialize_struct(stringify!($name), &["s", "p"], V)
            }
        }
    };
}

def_innever_copy!(Ic8, 1);
def_innever_copy!(Ic16, 2);
def_innever_copy!(Ic24, 3);
def_innever_copy!(Ic32, 4);
def_innever_copy!(Ic40, 5);
def_innever_copy!(Ic48, 6);
def_innever_copy!(Ic56, 7);
def_innever_copy!(Ic64, 8);
def_innever_copy!(Ic72, 9);
def_innever_copy!(Ic80, 10);
def_innever_copy!(Ic96, 12);
def_innever_copy!(Ic112, 14);
def_innever_copy!(Ic128, 16);
def_innever_copy!(Ic160, 20);
def_innever_copy!(Ic192, 24);
def_innever_copy!(Ic256, 32);

def_innever_drop!(Id24, 0);
def_innever_drop!(Id32, 1);
def_innever_drop!(Id40, 2);
def_innever_drop!(Id48, 3);
def_innever_drop!(Id56, 4);
def_innever_drop!(Id64, 5);
def_innever_drop!(Id72, 6);
def_innever_drop!(Id80, 7);
def_innever_drop!(Id96, 9);
def_innever_drop!(Id112, 11);
def_innever_drop!(Id128, 13);
def_innever_drop!(Id160, 17);
def_innever_drop!(Id192, 21);
def_innever_drop!(Id256, 29);

def_local_small!(Ls1, u8, 0u8);
def_local_small!(Ls2, u16, 0u16);
def_local_small!(Ls4, u32, 0u32);
def_local_small!(Ls8, u64, 0u64);
def_local_small!(Ls12, [u32; 3], [0u32; 3]);
def_local_small!(Ls20, [u8; 20], [0u8; 20]);
def_local_small!(Ls32, [u8; 32], [0u8; 32]);

def_local_large_drop!(Ld72, 6);
def_local_large_drop!(Ld112, 11);
def_local_large_drop!(Ld160, 17);
def_local_large_drop!(Ld192, 21);
def_local_large_drop!(Ld256, 29);

#[inline(never)]
fn de_twice<T: for<'de> Deserialize<'de>>(buf: &[u8]) {
    let _ = core::hint::black_box(rmp_serde::from_slice::<T>(buf));
    let mut de = rmp_serde::Deserializer::from_read_ref(buf);
    let _ = core::hint::black_box(T::deserialize(&mut de));
}

macro_rules! ex_nested_val {
    ($T:ty, $buf:ident) => {{
        de_twice::<Vec<$T>>($buf);
        de_twice::<VecDeque<$T>>($buf);
        de_twice::<Option<$T>>($buf);
        de_twice::<Option<Vec<$T>>>($buf);
        de_twice::<Vec<Option<$T>>>($buf);
        de_twice::<Box<$T>>($buf);
        de_twice::<Arc<$T>>($buf);
        de_twice::<Rc<$T>>($buf);
        de_twice::<Box<[$T]>>($buf);
        de_twice::<($T, $T)>($buf);
        de_twice::<(u64, $T)>($buf);
        de_twice::<(String, $T)>($buf);
        de_twice::<(u64, u64, $T)>($buf);
        de_twice::<(u64, u64, u64, $T)>($buf);
        de_twice::<Vec<(u64, $T)>>($buf);
        de_twice::<Vec<(String, $T)>>($buf);
        de_twice::<Option<(u64, $T)>>($buf);
        de_twice::<BTreeMap<u64, $T>>($buf);
        de_twice::<BTreeMap<String, $T>>($buf);
        de_twice::<BTreeMap<u64, Vec<$T>>>($buf);
        de_twice::<BTreeMap<String, Vec<$T>>>($buf);
        de_twice::<BTreeMap<u64, Option<$T>>>($buf);
        de_twice::<HashMap<u64, $T>>($buf);
        de_twice::<HashMap<String, $T>>($buf);
        de_twice::<HashMap<u64, Vec<$T>>>($buf);
        de_twice::<IndexMap<u64, $T>>($buf);
        de_twice::<IndexMap<String, $T>>($buf);
        de_twice::<Option<BTreeMap<u64, $T>>>($buf);
        de_twice::<Option<HashMap<String, $T>>>($buf);
    }};
}

macro_rules! ex_opaque_key {
    ($K:ty, $buf:ident) => {{
        de_twice::<BTreeSet<$K>>($buf);
        de_twice::<HashSet<$K>>($buf);
        de_twice::<IndexSet<$K>>($buf);
        de_twice::<Option<BTreeSet<$K>>>($buf);
        de_twice::<BTreeMap<$K, u64>>($buf);
        de_twice::<BTreeMap<$K, Ic32>>($buf);
        de_twice::<BTreeMap<$K, Id48>>($buf);
        de_twice::<BTreeMap<$K, Vec<Id32>>>($buf);
        de_twice::<HashMap<$K, u64>>($buf);
        de_twice::<HashMap<$K, Id48>>($buf);
        de_twice::<IndexMap<$K, u64>>($buf);
        de_twice::<IndexMap<$K, Id48>>($buf);
        de_twice::<Vec<($K, u64)>>($buf);
        de_twice::<Vec<($K, Id48)>>($buf);
    }};
}

#[inline(never)]
pub fn exercise_all(buf: &[u8]) {
    // Primitive Option / nested Option / multi-tuple combinations
    de_twice::<Option<bool>>(buf);
    de_twice::<Option<u8>>(buf);
    de_twice::<Option<u16>>(buf);
    de_twice::<Option<u32>>(buf);
    de_twice::<Option<u64>>(buf);
    de_twice::<Option<u128>>(buf);
    de_twice::<Option<i64>>(buf);
    de_twice::<Option<f32>>(buf);
    de_twice::<Option<f64>>(buf);
    de_twice::<Option<String>>(buf);
    de_twice::<Option<Vec<u8>>>(buf);
    de_twice::<Option<Vec<u64>>>(buf);
    de_twice::<Option<Vec<String>>>(buf);
    de_twice::<Option<BTreeMap<String, u64>>>(buf);
    de_twice::<Option<BTreeMap<u64, u64>>>(buf);
    de_twice::<Option<HashMap<String, u64>>>(buf);
    de_twice::<Option<IndexMap<String, u64>>>(buf);
    de_twice::<Option<BTreeSet<u64>>>(buf);
    de_twice::<Option<HashSet<String>>>(buf);
    de_twice::<(u64, u64, u64, u64)>(buf);
    de_twice::<(u64, u64, u64, u64, u64)>(buf);
    de_twice::<(String, u64, u64, bool)>(buf);
    de_twice::<[u64; 5]>(buf);
    de_twice::<[u64; 6]>(buf);
    de_twice::<[String; 2]>(buf);
    de_twice::<[String; 3]>(buf);
    de_twice::<[String; 4]>(buf);
    de_twice::<BTreeMap<u64, BTreeMap<u64, u64>>>(buf);
    de_twice::<BTreeMap<String, BTreeMap<String, u64>>>(buf);
    de_twice::<BTreeMap<u64, BTreeSet<u64>>>(buf);
    de_twice::<HashMap<u64, HashSet<u64>>>(buf);
    de_twice::<Vec<Vec<String>>>(buf);
    de_twice::<Vec<Vec<Id32>>>(buf);
    de_twice::<Vec<Vec<Ic32>>>(buf);

    ex_nested_val!(Ic8, buf);
    ex_nested_val!(Ic16, buf);
    ex_nested_val!(Ic24, buf);
    ex_nested_val!(Ic32, buf);
    ex_nested_val!(Ic40, buf);
    ex_nested_val!(Ic48, buf);
    ex_nested_val!(Ic56, buf);
    ex_nested_val!(Ic64, buf);
    ex_nested_val!(Ic72, buf);
    ex_nested_val!(Ic80, buf);
    ex_nested_val!(Ic96, buf);
    ex_nested_val!(Ic112, buf);
    ex_nested_val!(Ic128, buf);
    ex_nested_val!(Ic160, buf);
    ex_nested_val!(Ic192, buf);
    ex_nested_val!(Ic256, buf);

    ex_nested_val!(Id24, buf);
    ex_nested_val!(Id32, buf);
    ex_nested_val!(Id40, buf);
    ex_nested_val!(Id48, buf);
    ex_nested_val!(Id56, buf);
    ex_nested_val!(Id64, buf);
    ex_nested_val!(Id72, buf);
    ex_nested_val!(Id80, buf);
    ex_nested_val!(Id96, buf);
    ex_nested_val!(Id112, buf);
    ex_nested_val!(Id128, buf);
    ex_nested_val!(Id160, buf);
    ex_nested_val!(Id192, buf);
    ex_nested_val!(Id256, buf);

    ex_nested_val!(Ls1, buf);
    ex_nested_val!(Ls2, buf);
    ex_nested_val!(Ls4, buf);
    ex_nested_val!(Ls8, buf);
    ex_nested_val!(Ls12, buf);
    ex_nested_val!(Ls20, buf);
    ex_nested_val!(Ls32, buf);
    ex_nested_val!(Ld72, buf);
    ex_nested_val!(Ld112, buf);
    ex_nested_val!(Ld160, buf);
    ex_nested_val!(Ld192, buf);
    ex_nested_val!(Ld256, buf);

    ex_opaque_key!(Ic8, buf);
    ex_opaque_key!(Ic16, buf);
    ex_opaque_key!(Ic24, buf);
    ex_opaque_key!(Ic32, buf);
    ex_opaque_key!(Id24, buf);
    ex_opaque_key!(Id32, buf);
    ex_opaque_key!(Ls4, buf);
    ex_opaque_key!(Ls8, buf);
    ex_opaque_key!(Ls20, buf);
    ex_opaque_key!(Ls32, buf);
}
