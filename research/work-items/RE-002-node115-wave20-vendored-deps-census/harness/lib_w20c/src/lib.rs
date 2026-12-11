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



#[inline(never)]
fn ex_ops<K, V>(n: usize)
where
    K: Hash + Eq + Default + Clone,
    V: Default,
{
    let mut m: IndexMap<K, V, RandomState> = IndexMap::with_capacity_and_hasher(n, RandomState::default());
    m.insert(K::default(), V::default());
    black_box(m.get(&K::default()).is_some());
    black_box(m.get_index_of(&K::default()));
    black_box(m.get_full(&K::default()).is_some());
    black_box(m.get_mut(&K::default()).is_some());
    black_box(m.contains_key(&K::default()));
    m.entry(K::default()).or_default();
    black_box(&mut m);
    black_box(m.swap_remove(&K::default()).is_some());
    black_box(m.shift_remove(&K::default()).is_some());
    drop(black_box(m));
}

macro_rules! ops_w {
    ($n:expr, $k:ty; $($w:literal)*) => { $(
        ex_ops::<$k, W<$w>>($n);
    )* };
}
macro_rules! ops_x {
    ($n:expr, $k:ty; $($w:literal)*) => { $(
        ex_ops::<$k, SV<$w>>($n);
        ex_ops::<$k, P<E5, $w>>($n);
        ex_ops::<$k, P<Big, $w>>($n);
    )* };
}

#[inline(never)]
fn ex_ops_all(n: usize) {
    ops_w!(n, u64; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
    ops_w!(n, u32; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
    ops_w!(n, [u8; 20]; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
    ops_w!(n, [u8; 32]; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
    ops_w!(n, String; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
    ops_x!(n, u64; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16);
    ops_x!(n, [u8; 20]; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16);
    ops_x!(n, String; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16);
}

pub fn run_all(buf: &[u8]) {
    ex_ops_all(buf.len());
}
