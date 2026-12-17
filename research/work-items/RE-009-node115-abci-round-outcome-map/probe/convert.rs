//! Uses of the pair type whose `grow` and merge sort already exist in an upstream crate.
include!("alloc.rs");
extern crate up;
use std::collections::{BTreeMap, VecDeque};
use up::*;

#[inline(never)]
pub fn insert(q: &mut VecDeque<(u64, Bundle)>, at: usize, v: (u64, Bundle)) {
    q.insert(at, v)
}
#[inline(never)]
pub fn promote(d: VecDeque<(u64, Bundle)>) -> BTreeMap<u64, Bundle> {
    d.into_iter().collect()
}

fn main() {
    use std::hint::black_box as b;
    b(push as fn(_, _));
    b(build as fn(_) -> _);
    b(insert as fn(_, _, _));
    b(promote as fn(_) -> _);
}
