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

#[inline(never)]
fn ex_indexmap<K, V, S>(n: usize)
where
    K: Hash + Eq + Default + Clone,
    V: Default + Clone,
    S: BuildHasher + Default + Clone,
{
    let mut m: IndexMap<K, V, S> = IndexMap::with_capacity_and_hasher(n, S::default());
    m.insert(K::default(), V::default());
    let (i, _) = m.insert_full(K::default(), V::default());
    black_box(i);
    black_box(m.get_index_of(&K::default()));
    black_box(m.get(&K::default()).is_some());
    black_box(m.get_mut(&K::default()).is_some());
    black_box(m.contains_key(&K::default()));
    m.entry(K::default()).or_insert_with(V::default);
    m.entry(K::default()).or_default();
    black_box(&mut m);
    m.reserve(n);
    let c = m.clone();
    black_box(&c);
    black_box(m.swap_remove(&K::default()).is_some());
    black_box(m.shift_remove(&K::default()).is_some());
    m.retain(|_, _| black_box(true));
    m.extend(c.clone());
    black_box(m.iter().count());
    black_box(m.keys().count());
    black_box(m.values().count());
    black_box(m.pop().is_some());
    let mut d: IndexMap<K, V, S> = IndexMap::default();
    black_box(&mut d);
    for (k, v) in c.into_iter() {
        d.insert(k, v);
    }
    let e: IndexMap<K, V, S> = d.clone().into_iter().collect();
    black_box(&e);
    drop(black_box(e));
    drop(black_box(d));
    drop(black_box(m));
}

#[inline(never)]
fn ex_indexset<K, S>(n: usize)
where
    K: Hash + Eq + Default + Clone,
    S: BuildHasher + Default + Clone,
{
    let mut m: IndexSet<K, S> = IndexSet::with_capacity_and_hasher(n, S::default());
    m.insert(K::default());
    black_box(m.insert_full(K::default()));
    black_box(m.get_index_of(&K::default()));
    black_box(m.contains(&K::default()));
    black_box(m.swap_remove(&K::default()));
    black_box(m.shift_remove(&K::default()));
    let c = m.clone();
    m.extend(c.clone());
    black_box(&mut m);
    let d: IndexSet<K, S> = c.into_iter().collect();
    drop(black_box(d));
    drop(black_box(m));
}

macro_rules! im_w {
    ($n:expr, $k:ty, $s:ty; $($w:literal)*) => { $( ex_indexmap::<$k, W<$w>, $s>($n); )* };
}
macro_rules! im_q {
    ($n:expr, $k:ty, $s:ty; $($w:literal)*) => { $( ex_indexmap::<$k, Q<$w>, $s>($n); )* };
}
macro_rules! im_v {
    ($n:expr, $s:ty; $($k:ty),*; $($v:ty),*) => { im_v!(@k $n, $s; [$($v),*]; $($k),*); };
    (@k $n:expr, $s:ty; $vs:tt; $($k:ty),*) => { $( im_v!(@v $n, $s, $k; $vs); )* };
    (@v $n:expr, $s:ty, $k:ty; [$($v:ty),*]) => { $( ex_indexmap::<$k, $v, $s>($n); )* };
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

macro_rules! light_w {
    ($n:expr; $($k:ty),*) => { $( light_w!(@one $n, $k); )* };
    (@one $n:expr, $k:ty) => {
        light_w!(@w $n, $k; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 34 36 38 40);
        light_w!(@q $n, $k; 0 1 2 3 4 5 6 7 8);
    };
    (@w $n:expr, $k:ty; $($w:literal)*) => { $( ex_im_light::<$k, W<$w>>($n); )* };
    (@q $n:expr, $k:ty; $($w:literal)*) => { $( ex_im_light::<$k, Q<$w>>($n); )* };
}

macro_rules! light_p {
    ($n:expr; $($k:ty),*) => { $( light_p!(@one $n, $k); )* };
    (@one $n:expr, $k:ty) => {
        light_p!(@a $n, $k; String, Vec<u64>, Vec<u8>, std::sync::Arc<u64>, Big, Option<String>, Vec<String>, Box<u64>);
    };
    (@a $n:expr, $k:ty; $($a:ty),*) => { $( light_p!(@w $n, $k, $a; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 18 20 22 24); )* };
    (@w $n:expr, $k:ty, $a:ty; $($w:literal)*) => { $( ex_im_light::<$k, P<$a, $w>>($n); )* };
}

#[inline(never)]
fn ex_im_matrix(n: usize) {
    light_w!(n; u8, u16, u32, u128, [u8; 20], [u8; 32], W<3>, W<4>, String);
    light_p!(n; u64, String, [u8; 20], [u8; 32], u32);
}

#[inline(never)]
fn ex_im_all(n: usize) {
    im_w!(n, u64, RandomState; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 42 44 46 48 52 56 60 64);
    im_q!(n, u64, RandomState; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16);
    im_w!(n, String, RandomState; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24);
    im_w!(n, u32, RandomState; 0 1 2 3 4 5 6 7 8);
    im_w!(n, [u8; 20], RandomState; 0 1 2 3 4 5 6 7 8 9 10 11 12);
    im_w!(n, [u8; 32], RandomState; 0 1 2 3 4 5 6 7 8);
    im_w!(n, W<2>, RandomState; 0 1 2 3 4 5 6 7 8);
    im_v!(n, RandomState; u64, String, u32, [u8; 20], W<2>; String, Vec<u8>, Vec<u64>, (String, u64), (u64, String), Option<String>, Vec<String>, Box<u64>);
    ex_indexset::<u64, RandomState>(n);
    ex_indexset::<u32, RandomState>(n);
    ex_indexset::<String, RandomState>(n);
    ex_indexset::<[u8; 20], RandomState>(n);
    ex_indexset::<[u8; 32], RandomState>(n);
    ex_indexset::<W<2>, RandomState>(n);
    ex_indexset::<W<3>, RandomState>(n);
    ex_indexset::<W<4>, RandomState>(n);
    ex_indexset::<(u64, u64), RandomState>(n);
    ex_indexset::<(String, u64), RandomState>(n);
    ex_indexset::<Vec<u8>, RandomState>(n);
}



/// String-carrying payload: element drop is a single inline dealloc.
#[derive(Clone, Default)]
pub struct SV<const N: usize>(pub String, pub W<N>);
/// Nested-vector payload: element drop contains an inner loop.
#[derive(Clone, Default)]
pub struct VV<const N: usize>(pub Vec<String>, pub W<N>);

macro_rules! sweep {
    ($n:expr, $k:ty; $($w:literal)*) => { $(
        ex_im_light::<$k, W<$w>>($n);
        ex_im_light::<$k, SV<$w>>($n);
        ex_im_light::<$k, P<Big, $w>>($n);
        ex_im_light::<$k, VV<$w>>($n);
    )* };
}

#[inline(never)]
fn ex_im_sweep(n: usize) {
    sweep!(n, u64; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128);
}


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

macro_rules! sweep_e {
    ($n:expr, $k:ty; $($w:literal)*) => { $(
        ex_im_light::<$k, P<E1, $w>>($n);
        ex_im_light::<$k, P<E2, $w>>($n);
        ex_im_light::<$k, P<E3, $w>>($n);
        ex_im_light::<$k, P<E4, $w>>($n);
        ex_im_light::<$k, P<E5, $w>>($n);
        ex_im_light::<$k, P<E6, $w>>($n);
        ex_im_light::<$k, P<E7, $w>>($n);
    )* };
}

#[inline(never)]
fn ex_im_sweep_e(n: usize) {
    sweep_e!(n, u64; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64);
}


pub fn run_all(buf: &[u8]) {
    ex_im_sweep_e(buf.len());
    ex_im_sweep(buf.len());
    ex_im_all(buf.len());
    ex_im_matrix(buf.len());
}
