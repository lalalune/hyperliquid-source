#![forbid(unsafe_code)]
#![allow(dead_code)]
//! glue2 round 4: BTreeMap<u64, V> and VecDeque<(u64, V)> for a 200-byte V with Vec<u64> at +0x30 and Option<Vec<[u8; 32]>> at +0x58
//! behind an Option<u64> tag (residual node #115 glue 0x1c5fd10), and a 216-byte two-variant Result over V. Fn pointers only.
use core::hint::black_box;
#[allow(unused_imports)]
use std::collections::{btree_map, BTreeMap, VecDeque};

pub type V200 = (Option<u64>, ([u64; 4], Vec<u64>), ([u64; 2], Option<Vec<[u8; 32]>>), [u64; 11]);

#[inline(never)]
pub fn run_all(_n: usize) -> usize {
    black_box(<BTreeMap<u64, V200> as FromIterator<(u64, V200)>>::from_iter::<Vec<(u64, V200)>> as fn(Vec<(u64, V200)>) -> BTreeMap<u64, V200>);
    black_box(core::ptr::drop_in_place::<V200> as unsafe fn(*mut V200));
    0
}
