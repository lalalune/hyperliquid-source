#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

//! Wave-20 bucket `rmp-serde-c` harness (node #115, high address band >= 0x4400000).
//!
//! Independently authored generic shapes that drive unmodified crates.io
//! `rmp-serde 1.3.0` / `serde_core 1.0.229` monomorphizations.  Leaf types are
//! opaque size/alignment stand-ins whose own `serialize` bodies are kept out of
//! line, so only generic rmp-serde / serde_core code (plus container iterator
//! layout) determines the compiled bytes; every call to a leaf is a relocation.

use serde::ser::{SerializeTuple, Serializer};
use serde::Serialize;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

// ---------------------------------------------------------------------------
// Opaque leaves with out-of-line `Serialize` bodies.
// ---------------------------------------------------------------------------
macro_rules! opaque {
    ($name:ident, $ty:ty, $zero:expr) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(pub $ty);
        impl Default for $name {
            fn default() -> Self {
                $name($zero)
            }
        }
        impl Serialize for $name {
            #[inline(never)]
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let mut t = s.serialize_tuple(2)?;
                t.serialize_element(core::hint::black_box(&self.0))?;
                t.serialize_element(stringify!($name))?;
                t.end()
            }
        }
    };
}

opaque!(W1, [u64; 1], [0; 1]);
opaque!(W2, [u64; 2], [0; 2]);
opaque!(W3, [u64; 3], [0; 3]);
opaque!(W4, [u64; 4], [0; 4]);
opaque!(W5, [u64; 5], [0; 5]);
opaque!(W6, [u64; 6], [0; 6]);
opaque!(W7, [u64; 7], [0; 7]);
opaque!(W8, [u64; 8], [0; 8]);
opaque!(W9, [u64; 9], [0; 9]);
opaque!(W10, [u64; 10], [0; 10]);
opaque!(W11, [u64; 11], [0; 11]);
opaque!(W13, [u64; 13], [0; 13]);
opaque!(W14, [u64; 14], [0; 14]);
opaque!(W16, [u64; 16], [0; 16]);
opaque!(W25, [u64; 25], [0; 25]);
opaque!(W27, [u64; 27], [0; 27]);
opaque!(W30, [u64; 30], [0; 30]);
opaque!(U8, u8, 0);
opaque!(U16, u16, 0);
opaque!(B20, [u8; 20], [0; 20]);
opaque!(B32, [u8; 32], [0; 32]);
opaque!(H20, [u32; 5], [0; 5]);
opaque!(H12, [u32; 3], [0; 3]);
opaque!(S10, [u16; 10], [0; 10]);

/// Zero-sized leaf (derived unit-struct `Serialize`, never reads through `&self`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize)]
pub struct Z;

// ---------------------------------------------------------------------------
// Record leaves: struct-shaped `Serialize` (one `serialize_struct` plus one field
// per element).  Large enough to stay out of line for real serializers, while the
// rmp-serde `OnlyBytes` probe folds to `Err` after inlining.
// ---------------------------------------------------------------------------
macro_rules! rec {
    ($name:ident, $elem:ty, $n:literal) => {
        #[derive(Clone, Copy)]
        pub struct $name(pub [$elem; $n]);
        impl Default for $name {
            fn default() -> Self {
                $name([0; $n])
            }
        }
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeStruct;
                let mut st = s.serialize_struct(stringify!($name), $n)?;
                for w in self.0.iter() {
                    st.serialize_field("f", w)?;
                }
                st.end()
            }
        }
    };
}
rec!(R1, u64, 1);
rec!(R2, u64, 2);
rec!(R14, u64, 14);
rec!(R3, u64, 3);
rec!(R4, u64, 4);
rec!(R5, u64, 5);
rec!(R7, u64, 7);
rec!(R8, u64, 8);
rec!(R11, u64, 11);
rec!(R12, u64, 12);
rec!(R13, u64, 13);
rec!(R16, u64, 16);
rec!(R24, u64, 24);
rec!(R25, u64, 25);
rec!(R27, u64, 27);
rec!(R34, u64, 34);
rec!(R38, u64, 38);
rec!(R45, u64, 45);
rec!(R96, u64, 96);
rec!(R6, u64, 6);
rec!(R9, u64, 9);
rec!(R10, u64, 10);
rec!(R19, u64, 19);
rec!(R36, u64, 36);
rec!(R43, u64, 43);
rec!(R64, u64, 64);
rec!(R162, u64, 162);
rec!(Q5, u32, 5);
rec!(Q3, u32, 3);

// Same-layout record aliases (distinct types => distinct `serialize_element` instances).
rec!(Ra1, u64, 1);
rec!(Ra2, u64, 2);
rec!(Ra3, u64, 3);
rec!(Ra4, u64, 4);
rec!(Ra5, u64, 5);
rec!(Ra6, u64, 6);
rec!(Ra7, u64, 7);
rec!(Ra8, u64, 8);
rec!(Ra9, u64, 9);
rec!(Ra10, u64, 10);
rec!(Ra11, u64, 11);
rec!(Ra12, u64, 12);
rec!(Ra13, u64, 13);
rec!(Ra14, u64, 14);
rec!(Rb1, u64, 1);
rec!(Rb2, u64, 2);
rec!(Rb3, u64, 3);
rec!(Rb4, u64, 4);
rec!(Rb5, u64, 5);
rec!(Rb6, u64, 6);
rec!(Rb7, u64, 7);
rec!(Rb8, u64, 8);
rec!(Rb9, u64, 9);
rec!(Rb10, u64, 10);
rec!(Rb11, u64, 11);
rec!(Rb12, u64, 12);
rec!(Rb13, u64, 13);
rec!(Rb14, u64, 14);
rec!(P11, u16, 11);

/// Derived newtype scalar keys.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize)]
pub struct Nu64(pub u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize)]
pub struct Ni64(pub i64);

/// Two distinct newtype names over the same `Vec<T>` so the shared
/// `serialize_newtype_struct::<Vec<T>>` keeps `name` as a runtime argument.
#[derive(Serialize, Default)]
pub struct NewA<T>(pub Vec<T>);
#[derive(Serialize, Default)]
pub struct NewB<T>(pub Vec<T>);

// ---------------------------------------------------------------------------
// Family A: a map stored either as a VecDeque of pairs or as a BTreeMap,
// serialized as a sequence of (key, value) pairs via `collect_seq`.  The
// iterator's `next`/`size_hint` are ordinary (non-`#[inline]`) trait methods.
// ---------------------------------------------------------------------------
pub enum DqMap<K, V> {
    Deque(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

pub enum DqIter<'a, K, V> {
    Deque(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for DqIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            DqIter::Deque(it) => it.next().map(|(k, v)| (k, v)),
            DqIter::Tree(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            DqIter::Deque(it) => it.size_hint(),
            DqIter::Tree(it) => it.size_hint(),
        }
    }
}

impl<K: Serialize, V: Serialize> Serialize for DqMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let it = match self {
            DqMap::Deque(d) => DqIter::Deque(d.iter()),
            DqMap::Tree(t) => DqIter::Tree(t.iter()),
        };
        s.collect_seq(it)
    }
}

// ---------------------------------------------------------------------------
// Family B: `#[serde(flatten)]` parents -> `SerializeMap::serialize_entry`.
// ---------------------------------------------------------------------------
#[derive(Serialize, Default)]
pub struct FlatInner {
    pub x: u64,
    pub y: u64,
}

#[derive(Serialize)]
pub struct Flat2<A> {
    pub a: A,
    pub b: A,
    #[serde(flatten)]
    pub inner: FlatInner,
}

#[derive(Serialize)]
pub struct FlatAB<A, B> {
    pub a: A,
    pub b: B,
    #[serde(flatten)]
    pub inner: FlatInner,
}

/// Plain (non-flatten) two-field host: fields serialize directly on the
/// caller's serializer, never through an unknown-length compound buffer.
#[derive(Serialize)]
pub struct Plain2<A> {
    pub a: A,
    pub b: A,
}

#[derive(Serialize)]
pub struct Nest2<A> {
    pub p: Flat2<A>,
    pub q: Flat2<A>,
    #[serde(flatten)]
    pub inner: FlatInner,
}

// ---------------------------------------------------------------------------
// Shared driver: serialize through both `to_vec` (tuple config) and
// `to_vec_named` (struct-map config).
// ---------------------------------------------------------------------------
#[inline(never)]
pub fn ser_all<T: Serialize>(v: &T) {
    let _ = core::hint::black_box(rmp_serde::to_vec(v));
    let _ = core::hint::black_box(rmp_serde::to_vec_named(v));
}
