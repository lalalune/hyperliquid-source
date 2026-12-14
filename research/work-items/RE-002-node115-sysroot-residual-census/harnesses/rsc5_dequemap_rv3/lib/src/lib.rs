#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! dequemap reviewer probe rv3: the rsc5_dequemap_m T96 recipe (one module per glue or caller group; default
//! codegen units) with the BTreeMap<i64, V> callers re-spelled so V puts R96 = Result<VecDeque<([i64; 4], V64)>,
//! BTreeMap<[i64; 4], V64>> at V+0 instead of after the u64: V = ((R96, [u64; 4]), u64), (R96, ([u64; 4], u64)),
//! ((R96, [u64; 4]), i64). The T96 glue (VecDeque<([i64; 4], V64)>, R96, V64, inner IntoIter) is kept as in m.
//! Fn pointers only; default codegen units.
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
macro_rules! inner { ($k:ty, $v:ty) => {
    dp!(BTreeMap<$k, $v>);
    nx!(btree_map::IntoIter<$k, $v>, ($k, $v));
    nb!(btree_map::IntoIter<$k, $v>, ($k, $v));
}; }
macro_rules! mapops { ($k:ty, $v:ty) => {
    black_box(BTreeMap::<$k, $v>::insert as fn(&mut BTreeMap<$k, $v>, $k, $v) -> Option<$v>);
    black_box(BTreeMap::<$k, $v>::entry as fn(&'static mut BTreeMap<$k, $v>, $k) -> btree_map::Entry<'static, $k, $v>);
    black_box(btree_map::VacantEntry::<'static, $k, $v>::insert_entry as fn(btree_map::VacantEntry<'static, $k, $v>, $v) -> btree_map::OccupiedEntry<'static, $k, $v>);
    black_box(btree_map::VacantEntry::<'static, $k, $v>::insert as fn(btree_map::VacantEntry<'static, $k, $v>, $v) -> &'static mut $v);
    black_box(BTreeMap::<$k, $v>::remove::<$k> as fn(&mut BTreeMap<$k, $v>, &$k) -> Option<$v>);
    black_box(btree_map::OccupiedEntry::<'static, $k, $v>::remove_entry as fn(btree_map::OccupiedEntry<'static, $k, $v>) -> ($k, $v));
    black_box(btree_map::OccupiedEntry::<'static, $k, $v>::remove as fn(btree_map::OccupiedEntry<'static, $k, $v>) -> $v);
    black_box(<BTreeMap<$k, $v> as FromIterator<($k, $v)>>::from_iter::<Vec<($k, $v)>> as fn(Vec<($k, $v)>) -> BTreeMap<$k, $v>);
    black_box(<BTreeMap<$k, $v> as Clone>::clone as fn(&BTreeMap<$k, $v>) -> BTreeMap<$k, $v>);
    black_box(BTreeMap::<$k, $v>::pop_first as fn(&mut BTreeMap<$k, $v>) -> Option<($k, $v)>);
    black_box(BTreeMap::<$k, $v>::pop_last as fn(&mut BTreeMap<$k, $v>) -> Option<($k, $v)>);
    black_box(BTreeMap::<$k, $v>::split_off::<$k> as fn(&mut BTreeMap<$k, $v>, &$k) -> BTreeMap<$k, $v>);
    black_box(BTreeMap::<$k, $v>::append as fn(&mut BTreeMap<$k, $v>, &mut BTreeMap<$k, $v>));
    dp!(BTreeMap<$k, $v>, btree_map::IntoIter<$k, $v>, ($k, $v), Vec<($k, $v)>);
    nx!(btree_map::IntoIter<$k, $v>, ($k, $v));
    nb!(btree_map::IntoIter<$k, $v>, ($k, $v));
}; }

pub type R1 = Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>;
pub type R2 = Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 21]>>;
pub type V64 = (R1, R2);
pub type R96 = Result<VecDeque<([i64; 4], V64)>, BTreeMap<[i64; 4], V64>>;
pub type Q0 = ((R96, [u64; 4]), u64);
pub type Q1 = (R96, ([u64; 4], u64));
pub type Q2 = ((R96, [u64; 4]), i64);

/// T96 glue as in rsc5_dequemap_m
pub mod g96 { use super::*;
    #[inline(never)] pub fn a() { dp!(VecDeque<([i64; 4], V64)>, R96); }
    #[inline(never)] pub fn b() { dp!(Q0, (R96, [u64; 4]), Vec<([i64; 4], V64)>); }
    #[inline(never)] pub fn c() { dp!(V64, R1, R2, ([i64; 4], V64)); }
    #[inline(never)] pub fn d() { inner!([i64; 4], V64); dp!(btree_map::IntoIter<[i64; 4], V64>); }
    #[inline(never)] pub fn e() { inner!([u64; 4], [u64; 9]); inner!(u64, [u32; 21]); }
}
/// BTreeMap<i64, Q> callers, R96 at V+0
pub mod q0 { use super::*; #[inline(never)] pub fn a() { mapops!(i64, Q0); } }
pub mod q1 { use super::*; #[inline(never)] pub fn a() { mapops!(i64, Q1); } }
pub mod q2 { use super::*; #[inline(never)] pub fn a() { mapops!(i64, Q2); } }
pub fn run_all(_n: usize) {
    g96::a(); g96::b(); g96::c(); g96::d(); g96::e(); q0::a(); q1::a(); q2::a();
}
