#![forbid(unsafe_code)]
#![allow(dead_code)]
//! mapdrop round 4 (g): BTreeMap<u64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>> drop (the
//! IntoIter drop inlined; that IntoIter drop is instantiated in rsc4_mapdrop_f, so this lives in a
//! separate crate) under the IntoIter and inner-map fn-pointer context recipe; codegen-units = 2.
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
/// 0x3936bb0
#[inline(never)] pub fn v0() {
    dp!(BTreeMap<u64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>);
    nx!(btree_map::IntoIter<u64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>, (u64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>));
    nb!(btree_map::IntoIter<u64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>, (u64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>));
    dp!(BTreeMap<u64, [u32; 5]>);
    nx!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
    nb!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
}
/// 0x3936bb0 (layout-equal key)
#[inline(never)] pub fn v1() {
    dp!(BTreeMap<i64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>);
    nx!(btree_map::IntoIter<i64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>, (i64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>));
    nb!(btree_map::IntoIter<i64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>>, (i64, Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u32; 5]>>));
    dp!(BTreeMap<u64, [u32; 5]>);
    nx!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
    nb!(btree_map::IntoIter<u64, [u32; 5]>, (u64, [u32; 5]));
}
pub fn run_all(_n: usize) -> usize { v0(); v1(); 0 }
