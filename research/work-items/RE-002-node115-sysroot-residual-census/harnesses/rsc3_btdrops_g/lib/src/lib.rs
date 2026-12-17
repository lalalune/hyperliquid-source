//! std-only VecDeque<T>::insert/insert_mut whose element T is a std tuple reproducing the drop glue that the
//! #115 landing pads call: a tagged-enum prefix (its u64-wide tag niche sorts it first) and BTreeMap-or-Vec
//! capacity-niche enums. Each T owns its inner map type, and IntoIter::next is referenced for each inner map so
//! dying_next stays out of line while IntoIter::drop inlines into the glue (residual node #115, btdrops).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use core::hint::black_box;
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet, VecDeque};

pub type E40 = Result<BTreeMap<u64, [u64; 4]>, (Vec<[u64; 5]>, u64)>;
pub type T80 = (Result<[u64; 2], u64>, E40, [u64; 3]);
pub type E32 = Result<BTreeMap<u32, [u64; 3]>, (Vec<[u64; 4]>, u64)>;
pub type T104 = (Result<[u64; 3], u64>, E32, [u64; 5]);
pub type E20 = Result<BTreeSet<[u8; 20]>, (Vec<[u8; 20]>, u64)>;
pub type T64 = (E20, E20);

macro_rules! dq {
    ($($t:ty),* $(,)?) => { $(
        black_box(VecDeque::<$t>::insert as fn(&mut VecDeque<$t>, usize, $t));
        black_box(VecDeque::<$t>::insert_mut as for<'a> fn(&'a mut VecDeque<$t>, usize, $t) -> &'a mut $t);
        black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t));
    )* };
}

#[inline(never)]
pub fn push<T>(d: &mut VecDeque<T>, v: T) {
    d.push_back(v);
}

#[inline(never)]
pub fn glue() {
    dq!(T80, T104, T64);
    black_box(<btree_map::IntoIter<u64, [u64; 4]> as Iterator>::next as fn(&mut btree_map::IntoIter<u64, [u64; 4]>) -> Option<(u64, [u64; 4])>);
    black_box(<btree_map::IntoIter<u32, [u64; 3]> as Iterator>::next as fn(&mut btree_map::IntoIter<u32, [u64; 3]>) -> Option<(u32, [u64; 3])>);
    black_box(<btree_set::IntoIter<[u8; 20]> as Iterator>::next as fn(&mut btree_set::IntoIter<[u8; 20]>) -> Option<[u8; 20]>);
}

pub fn run_all(n: usize) -> usize {
    glue();
    let mut d: VecDeque<T64> = VecDeque::new();
    push(&mut d, (Err((vec![[n as u8; 20]], 1)), Ok(BTreeSet::new())));
    black_box(d).len()
}
