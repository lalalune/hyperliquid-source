#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]
//! Wave-21 hb_small lane harness (program 1: drop glue). Independently authored callers that
//! instantiate unmodified indexmap 2.7.1 / hashbrown 0.15.2 drop glue for a matrix of harness
//! payload types. Type names are harness labels, not claims about the node's types.

use core::any::Any;
use core::hint::black_box;
use std::collections::hash_map::RandomState;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hash};
use std::sync::Arc;

use indexmap::{IndexMap, IndexSet};

/// Plain-old-data payload of N machine words (trivially droppable, Copy).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct W<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for W<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

/// Pair of a drop-carrying head and a POD tail of N words.
#[derive(Clone, Default)]
pub struct P<A, const N: usize>(pub A, pub W<N>);

/// Struct with several owned buffers so its drop glue is out-of-line.
#[derive(Clone, Default)]
pub struct Big {
    pub a: String,
    pub b: Vec<u64>,
    pub c: String,
    pub d: Vec<String>,
}

/// Two owned strings.
#[derive(Clone, Default)]
pub struct Two(pub String, pub String);

/// Three owned buffers (medium-size element drop).
#[derive(Clone, Default)]
pub struct Three(pub String, pub Vec<u64>, pub String);

/// Four owned strings (element drop small enough to inline into `Vec::drop`, which then stays
/// out of line).
#[derive(Clone, Default)]
pub struct Four(pub String, pub String, pub String, pub String);
/// Four (String, word) pairs.
#[derive(Clone, Default)]
pub struct Q4(pub P<String, 1>, pub P<String, 1>, pub P<String, 1>, pub P<String, 1>);

/// Out-of-line-dropped, niche-free head (B-tree map).
pub type BT = BTreeMap<u64, u64>;

/// Head followed by n separate words (each in the same alignment group, so the head stays at
/// offset 0 of the value).
#[derive(Clone, Default)]
pub struct V1<A>(pub A, pub u64);
#[derive(Clone, Default)]
pub struct V2<A>(pub A, pub u64, pub u64);
#[derive(Clone, Default)]
pub struct V3<A>(pub A, pub u64, pub u64, pub u64);
#[derive(Clone, Default)]
pub struct V5<A>(pub A, pub u64, pub u64, pub u64, pub u64, pub u64);

/// Hash builder with 16-byte alignment (places the map core at offset 0x10).
#[derive(Clone, Copy, Default)]
#[repr(align(16))]
pub struct S16(pub u64);
impl BuildHasher for S16 {
    type Hasher = std::collections::hash_map::DefaultHasher;
    fn build_hasher(&self) -> Self::Hasher {
        std::collections::hash_map::DefaultHasher::new()
    }
}

/// Force standalone drop glue for T through a trait-object vtable.
#[inline(never)]
fn glue<T: Default + 'static>() {
    let b: Box<dyn Any> = Box::new(T::default());
    drop(black_box(b));
}

#[inline(never)]
fn im_glue<K: Default + 'static, V: Default + 'static>() {
    glue::<IndexMap<K, V, RandomState>>();
    glue::<Option<IndexMap<K, V, RandomState>>>();
}

#[inline(never)]
fn im_glue16<K: Default + 'static, V: Default + 'static>() {
    glue::<IndexMap<K, V, S16>>();
    glue::<Option<IndexMap<K, V, S16>>>();
}

macro_rules! pw {
    ($k:ty, $a:ty; $($w:literal)*) => { $( im_glue::<$k, P<$a, $w>>(); )* };
}
macro_rules! pw16 {
    ($k:ty, $a:ty; $($w:literal)*) => { $( im_glue16::<$k, P<$a, $w>>(); )* };
}
macro_rules! ww16 {
    ($k:ty; $($w:literal)*) => { $( im_glue16::<$k, W<$w>>(); )* };
}
macro_rules! nest {
    ($k:ty; $($m:literal)*) => { $(
        im_glue::<$k, P<Vec<P<String, $m>>, 0>>();
        im_glue::<$k, P<Vec<P<String, $m>>, 1>>();
        im_glue::<$k, P<Vec<P<String, $m>>, 2>>();
        im_glue::<$k, P<Vec<P<String, $m>>, 3>>();
        im_glue::<$k, P<Vec<P<String, $m>>, 4>>();
    )* };
}
macro_rules! ww {
    ($k:ty; $($w:literal)*) => { $( im_glue::<$k, W<$w>>(); )* };
}

#[inline(never)]
fn sweep_p() {
    pw!(u64, String; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    pw!(u64, Vec<u64>; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    pw!(u64, Vec<u32>; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    pw!(u64, Vec<W<2>>; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    pw!(u64, Vec<W<3>>; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    pw!(u64, Box<W<2>>; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    pw!(u64, Arc<u64>; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    pw!(u64, Option<String>; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    pw!(u64, Big; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    pw!(u64, Vec<String>; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    pw!(u64, Two; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
}

#[inline(never)]
fn sweep_v3() {
    nest!(u64; 0 1 2 3 4 5 6 7 8);
    pw!(u32, BT; 0 1 2 3 4 5 6 7 8 9 10 11 12);
    pw!(u64, BT; 0 1 2 3 4 5 6 7 8 9 10 11 12);
    pw!(u64, Three; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16);
    pw16!(u64, String; 0 1 2 3 4 5 6 7 8);
    ww16!(u64; 0 1 2 3 4 5 6 7 8 9 10 11 12);
    im_glue::<String, serde_json::Value>();
    im_glue::<String, Vec<serde_json::Value>>();
}

macro_rules! vk {
    ($k:ty; $($a:ty),*) => { $(
        im_glue::<$k, $a>();
        im_glue::<$k, V1<$a>>();
        im_glue::<$k, V2<$a>>();
        im_glue::<$k, V3<$a>>();
        im_glue::<$k, V5<$a>>();
    )* };
}

#[inline(never)]
fn sweep_v4() {
    vk!(u32; BT, Big, Three, Two, String, Vec<u64>);
    vk!(u16; BT, Big, Three);
    pw!(String, Three; 0 1 2 3 4 5 6 7 8);
    pw!(String, Two; 0 1 2 3 4 5 6 7 8);
    pw!(String, Big; 0 1 2 3 4 5 6 7 8);
    pw!(String, BT; 0 1 2 3 4 5 6 7 8);
}

macro_rules! nest2 {
    ($($m:literal)*) => { $(
        im_glue::<W<2>, Vec<P<String, $m>>>();
        im_glue::<W<3>, Vec<P<String, $m>>>();
        im_glue::<u64, V2<Vec<P<String, $m>>>>();
        im_glue::<u32, V3<Vec<P<String, $m>>>>();
        im_glue::<String, Vec<P<String, $m>>>();
    )* };
}

#[inline(never)]
fn sweep_v5() {
    pw!(u64, Four; 0 1 2 3 4 5 6 7 8 9 10 11 12);
    pw!(String, Four; 0 1 2 3 4 5 6 7 8);
    pw!(u64, Q4; 0 1 2 3 4 5 6 7 8);
    vk!(W<3>; Q4, Four);
    nest2!(2 3 4 5 6);
}

#[inline(never)]
fn sweep_w() {
    ww!(u64; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30);
    ww!(String; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
}

#[inline(never)]
fn sets() {
    glue::<IndexSet<u64, RandomState>>();
    glue::<IndexSet<String, RandomState>>();
    glue::<IndexSet<W<2>, RandomState>>();
    glue::<IndexSet<W<3>, RandomState>>();
    glue::<IndexSet<W<4>, RandomState>>();
    glue::<Option<IndexSet<u64, RandomState>>>();
    glue::<Option<IndexSet<String, RandomState>>>();
}

pub fn run_all(buf: &[u8]) {
    black_box(buf.len());
    sweep_p();
    sweep_v3();
    sweep_v4();
    sweep_v5();
    sweep_w();
    sets();
}
