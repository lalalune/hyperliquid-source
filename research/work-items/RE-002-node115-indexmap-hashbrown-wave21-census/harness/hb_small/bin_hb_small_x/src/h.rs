//! hb_small lane, program x: `Clone`. Independently authored callers that instantiate
//! unmodified indexmap 2.7.1 `Clone` impls through function pointers. Each (K, V) pair is used
//! with exactly one hash builder so `IndexMapCore::clone` has a single caller.
//! Type names are harness labels, not claims about the node's types.
#![allow(dead_code, non_camel_case_types)]

use core::hint::black_box;
use std::collections::hash_map::{DefaultHasher, RandomState};
use std::hash::{BuildHasher, BuildHasherDefault, Hash};

use indexmap::IndexMap;

/// Plain-old-data payload of N machine words (trivially droppable, Copy).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct W<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for W<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

/// String-carrying payload: non-trivial clone and drop.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct SV<const N: usize>(pub String, pub W<N>);

/// Zero-sized hash builder.
pub type ZS = BuildHasherDefault<DefaultHasher>;

/// Standalone `Clone::clone` through a function pointer.
#[inline(never)]
fn cl<K, V, S>()
where
    K: Hash + Eq + Default + Clone,
    V: Default + Clone,
    S: BuildHasher + Default + Clone,
{
    let f: fn(&IndexMap<K, V, S>) -> IndexMap<K, V, S> = <IndexMap<K, V, S> as Clone>::clone;
    let t: IndexMap<K, V, S> = IndexMap::default();
    let c = black_box(f)(black_box(&t));
    drop(black_box(c));
}

macro_rules! rs_sv { ($($w:literal)*) => { $( cl::<u64, SV<$w>, RandomState>(); )* }; }
macro_rules! rs_w { ($($w:literal)*) => { $( cl::<u64, W<$w>, RandomState>(); )* }; }
macro_rules! zs_sv { ($($w:literal)*) => { $( cl::<W<1>, SV<$w>, ZS>(); )* }; }
macro_rules! zs_w { ($($w:literal)*) => { $( cl::<W<1>, W<$w>, ZS>(); )* }; }

#[inline(never)]
fn sweep() {
    rs_sv!(2 3 4 7 8 9 10 12);
}

pub fn run_all(buf: &[u8]) {
    black_box(buf.len());
    sweep();
}
