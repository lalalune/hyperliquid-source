//! std-only VecDeque<T>::insert/insert_mut whose element T is a std tuple reproducing the drop glue that the
//! #115 landing pads call: Vec-or-BTreeMap capacity-niche enums behind a tagged-enum prefix (whose u64-wide tag
//! niche sorts it first), layouts solved from residual node #115 FDEs (btdrops package).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use core::hint::black_box;
use std::collections::{btree_map, BTreeMap, BTreeSet, VecDeque};

pub type E40 = Result<(Vec<[u64; 5]>, u64), BTreeMap<u64, [u64; 4]>>;
pub type T80 = (Result<[u64; 2], u64>, E40, [u64; 3]);
pub type E32 = Result<(Vec<[u64; 4]>, u64), BTreeMap<u32, [u64; 3]>>;
pub type T104 = (Result<[u64; 3], u64>, E32, [u64; 5]);
pub type E20 = Result<(Vec<[u8; 20]>, u64), BTreeSet<[u8; 20]>>;
pub type T64 = (E20, E20);
pub type E40b = Result<BTreeMap<u64, [u64; 4]>, (Vec<[u64; 5]>, u64)>;
pub type T80b = (Result<[u64; 2], u64>, E40b, [u64; 3]);
pub type E32b = Result<BTreeMap<u32, [u64; 3]>, (Vec<[u64; 4]>, u64)>;
pub type T104b = (Result<[u64; 3], u64>, E32b, [u64; 5]);
pub type E20b = Result<BTreeSet<[u8; 20]>, (Vec<[u8; 20]>, u64)>;
pub type T64b = (E20b, E20b);

macro_rules! dq {
    ($($t:ty),* $(,)?) => { $(
        black_box(VecDeque::<$t>::insert as fn(&mut VecDeque<$t>, usize, $t));
        black_box(VecDeque::<$t>::insert_mut as for<'a> fn(&'a mut VecDeque<$t>, usize, $t) -> &'a mut $t);
        black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t));
    )* };
}
macro_rules! dp {
    ($($t:ty),* $(,)?) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* };
}

#[inline(never)]
pub fn push<T>(d: &mut VecDeque<T>, v: T) {
    d.push_back(v);
}

#[inline(never)]
pub fn glue() {
    dq!(T80, T104, T64, T80b, T104b, T64b);
    dp!(btree_map::IntoIter<u64, [u64; 4]>, btree_map::IntoIter<u32, [u64; 3]>, btree_map::IntoIter<[u8; 20], ()>);
}

pub fn run_all(n: usize) -> usize {
    glue();
    let mut d: VecDeque<T64> = VecDeque::new();
    push(&mut d, (Ok((vec![[n as u8; 20]], 1)), Err(BTreeSet::new())));
    black_box(d).len()
}
