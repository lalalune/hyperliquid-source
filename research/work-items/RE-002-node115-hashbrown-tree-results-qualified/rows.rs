//! Compile-only probe for Rust Result and collection destruction.
#![forbid(unsafe_code)]
use rmp_serde::decode::Error as DecodeError;
use serde_json::Error as JsonError;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::ptr::drop_in_place;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Pair<K, V>(pub K, pub V);

#[derive(PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Five {
    A,
    B,
    C,
    D,
    E,
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum TwentyThree {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    N,
    O,
    P,
    Q,
    R,
    S,
    T,
    U,
    V,
    W,
}

fn collect<K: Ord, V>(values: Vec<(K, V)>) -> BTreeMap<K, V> {
    values.into_iter().collect()
}

fn retain<T>() {
    black_box(drop_in_place::<T> as *const ());
}

fn json<K: Ord>() {
    type Set = BTreeSet<[u64; 2]>;
    retain::<Result<Pair<K, Set>, JsonError>>();
    retain::<Result<Pair<K, BTreeMap<u64, u64>>, JsonError>>();
    black_box(collect::<K, Set> as *const ());
    black_box(collect::<K, BTreeMap<u64, u64>> as *const ());
}

fn decode<K>() {
    retain::<std::collections::btree_map::IntoIter<K, u64>>();
    retain::<std::collections::btree_map::IntoIter<K, [u64; 2]>>();
    retain::<std::collections::btree_set::IntoIter<K>>();
    retain::<Result<BTreeSet<K>, DecodeError>>();
    retain::<Result<BTreeMap<K, String>, DecodeError>>();
    retain::<Result<BTreeMap<K, u64>, DecodeError>>();
    retain::<Result<BTreeMap<K, [u64; 2]>, DecodeError>>();
}

fn main() {
    #[cfg(retain_io)]
    retain::<std::io::Error>();
    retain::<DecodeError>();
    retain::<JsonError>();
    decode::<String>();
    decode::<u64>();
    decode::<[u64; 2]>();
    decode::<[u64; 3]>();
    decode::<[u64; 4]>();
    decode::<[u64; 5]>();
    decode::<[u8; 20]>();
    json::<u64>();
    json::<[u64; 3]>();
    json::<Five>();
    json::<TwentyThree>();
    black_box(collect::<[u64; 3], Pair<BTreeMap<u64, u64>, u64>> as *const ());
}
