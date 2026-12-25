#![forbid(unsafe_code)]
use l_vec::*;
use serde::Deserialize;
use serde::de::value::U8Deserializer;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const _: () = assert!(std::mem::size_of::<Pair352>() == 0x160);
const _: () = assert!(std::mem::align_of::<Pair352>() == 16);

#[inline(never)]
pub fn de_v352(s: &[u8]) -> Result<Vec<Pair352>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(s)
}
#[inline(never)]
pub fn de_v352_b(s: &[u8]) -> Result<Vec<Pair352>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(s)
}
#[inline(never)]
pub fn drop_vec_tx(v: Vec<TxEnv336>) {
    black_box(v);
}
#[inline(never)]
pub fn u8_p1(x: u8) {
    std::mem::forget(black_box(Pair352::deserialize(U8Deserializer::<rmp_serde::decode::Error>::new(x))));
}
#[inline(never)]
pub fn u8_p2(x: u8) {
    std::mem::forget(black_box(Pair352::deserialize(U8Deserializer::<rmp_serde::decode::Error>::new(x))));
}

fn main() {
    let mut v1: Vec<Pair352> = Vec::new();
    if black_box(false) {
        let mk_p0 = || P0 {
            a: BTreeMap::new(),
            b: BTreeMap::new(),
            c: BTreeSet::new(),
            u: MayUnwind,
            pad: [0; 29],
            al: 0,
        };
        force_grow_352(&mut v1, (0, TxEnv336::V0(mk_p0())));
        drop_vec_tx(Vec::new());
    }
    std::mem::forget(v1);
    let b = black_box(&[0u8; 4][..]);
    std::mem::forget(black_box(de_v352(b)));
    std::mem::forget(black_box(de_v352_b(b)));
    u8_p1(black_box(0));
    u8_p2(black_box(1));
}
