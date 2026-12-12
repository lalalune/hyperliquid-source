#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use core::hint::black_box;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash};

use indexmap::{IndexMap, IndexSet};

/// Plain-old-data payload of N machine words (trivially droppable).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct W<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for W<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

/// 16-byte-aligned payload.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Q<const N: usize>(pub [u128; N]);
impl<const N: usize> Default for Q<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

/// Pair of a drop-carrying field and a POD tail, to vary bucket drop layout.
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

#[inline(never)]
fn ex_im_light<K, V>(n: usize)
where
    K: Hash + Eq + Default,
    V: Default,
{
    let mut m: IndexMap<K, V, RandomState> = IndexMap::with_capacity_and_hasher(n, RandomState::default());
    m.insert(K::default(), V::default());
    black_box(&mut m);
    drop(black_box(m));
}

/// String-carrying payload: element drop is a single inline dealloc.
#[derive(Clone, Default)]
pub struct SV<const N: usize>(pub String, pub W<N>);
/// Nested-vector payload: element drop contains an inner loop.
#[derive(Clone, Default)]
pub struct VV<const N: usize>(pub Vec<String>, pub W<N>);

/// Element shapes with medium drop complexity (wave-20 drop-style sweep).
#[derive(Clone, Default)]
pub struct E1(pub String, pub String);
#[derive(Clone, Default)]
pub struct E2(pub String, pub Vec<u64>, pub String);
#[derive(Clone, Default)]
pub enum E3 {
    #[default]
    N,
    A(String),
    B(Vec<u8>),
}
#[derive(Clone, Default)]
pub struct E4(pub Option<String>, pub Option<Vec<u64>>);
#[derive(Clone, Default)]
pub struct E5(pub std::sync::Arc<u64>, pub String);
#[derive(Clone, Default)]
pub struct E6(pub Box<Big>);
#[derive(Clone, Default)]
pub struct E7(pub Vec<Vec<u64>>, pub String);


type FoldState = foldhash::fast::RandomState;

#[inline(never)]
fn ex_im_light_s<K, V, S>(n: usize)
where
    K: Hash + Eq + Default,
    V: Default,
    S: BuildHasher + Default,
{
    let mut m: IndexMap<K, V, S> = IndexMap::with_capacity_and_hasher(n, S::default());
    m.insert(K::default(), V::default());
    black_box(&mut m);
    drop(black_box(m));
}

#[inline(never)]
fn ex_im_opt<K, V>(n: usize)
where
    K: Hash + Eq + Default,
    V: Default,
{
    let mut m: IndexMap<K, V, RandomState> = IndexMap::with_capacity_and_hasher(n, RandomState::default());
    m.insert(K::default(), V::default());
    let mut o = if n > 3 { Some(m) } else { None };
    black_box(&mut o);
    drop(black_box(o));
}

#[inline(never)]
fn ex_hb_light<K, V>(n: usize)
where
    K: Hash + Eq + Default,
    V: Default,
{
    let mut m: hashbrown::HashMap<K, V> = hashbrown::HashMap::with_capacity(n);
    m.insert(K::default(), V::default());
    black_box(m.get(&K::default()).is_some());
    black_box(&mut m);
    drop(black_box(m));
}

macro_rules! sweep_unit {
    ($n:expr; $($w:literal)*) => { $(
        ex_im_light::<(), W<$w>>($n);
        ex_im_light::<(), SV<$w>>($n);
        ex_im_light::<(), P<Big, $w>>($n);
        ex_im_light::<(), P<E5, $w>>($n);
        ex_im_light::<(), VV<$w>>($n);
    )* };
}
macro_rules! sweep_fold {
    ($n:expr; $($w:literal)*) => { $(
        ex_im_light_s::<u64, W<$w>, FoldState>($n);
        ex_im_light_s::<u64, P<E5, $w>, FoldState>($n);
        ex_im_opt::<u64, W<$w>>($n);
        ex_im_opt::<u64, P<E5, $w>>($n);
        ex_im_opt::<u64, P<Big, $w>>($n);
        ex_im_opt::<u64, SV<$w>>($n);
    )* };
}
macro_rules! sweep_hb {
    ($n:expr; $($w:literal)*) => { $(
        ex_hb_light::<u64, W<$w>>($n);
        ex_hb_light::<u64, SV<$w>>($n);
        ex_hb_light::<[u8; 20], W<$w>>($n);
        ex_hb_light::<String, W<$w>>($n);
    )* };
}

#[inline(never)]
fn ex_im_sweep_b2(n: usize) {
    sweep_unit!(n; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16);
    sweep_fold!(n; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64);
    sweep_hb!(n; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32);
}

pub fn run_all(buf: &[u8]) {
    ex_im_sweep_b2(buf.len());
}
