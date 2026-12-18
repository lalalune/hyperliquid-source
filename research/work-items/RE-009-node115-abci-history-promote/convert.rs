//! Uses of the pair type whose `grow` and merge sort already exist in an upstream crate.
include!("../RE-009-node115-abci-round-outcome-map/probe/alloc.rs");
extern crate up;
use std::collections::{BTreeMap, VecDeque};
use up::*;

#[inline(never)]
pub fn insert(q: &mut VecDeque<(u64, Entry)>, at: usize, v: (u64, Entry)) {
    q.insert(at, v)
}
#[inline(never)]
pub fn promote(d: VecDeque<(u64, Entry)>) -> BTreeMap<u64, Entry> {
    d.into_iter().collect()
}

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<(u64, Entry)> as unsafe fn(_));
    std::hint::black_box(std::ptr::drop_in_place::<Vec<(u64, Entry)>> as unsafe fn(_));

    use std::hint::black_box as b;
    b(push as fn(_, _));
    b(build as fn(_) -> _);
    b(insert as fn(_, _, _));
    b(promote as fn(_) -> _);
}
