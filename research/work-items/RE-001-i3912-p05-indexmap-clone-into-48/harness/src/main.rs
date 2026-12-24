//! Clone of an `IndexMap` whose bucket is 48 bytes: `<[Bucket<K, V>] as SpecCloneIntoVec>::clone_into` (#115 0x5b540a0).
//! `Tuple` is the layout that reproduces #115; `Named` (same fields in a derived-Clone struct) is the negative control.
use indexmap::IndexMap;
use std::hint::black_box;

pub type Tuple = (Option<u64>, u64, u64);

#[derive(Clone)]
pub struct Named {
    pub a: Option<u64>,
    pub b: u64,
    pub c: u64,
}

#[inline(never)]
pub fn clone_tuple(m: &IndexMap<u64, Tuple>) -> IndexMap<u64, Tuple> {
    m.clone()
}

#[inline(never)]
pub fn clone_named(m: &IndexMap<u64, Named>) -> IndexMap<u64, Named> {
    m.clone()
}

fn main() {
    black_box(clone_tuple(black_box(&IndexMap::new())));
    black_box(clone_named(black_box(&IndexMap::new())));
}
