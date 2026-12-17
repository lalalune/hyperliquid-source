#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! nearhit round 6 (g): copy of rsc5_dequemap_rv2 whose VecDeque<Eb> context is reduced to rsc3_btdrops_f's
//! insert/insert_mut/drop_in_place (no push_back/push_front). Original description: dequemap reviewer probe rv2: the rsc5_dequemap_l T96 recipe (glue fn with the VecDeque/Result/element drops,
//! IntoIter and inner-map context; BTreeMap<u64, E> map operations; VecDeque<E> insert/push) with the T96 value
//! V replaced by Va = (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>)
//! or Vb = (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>)
//! and P72 replaced by 104-byte elements E holding R = Result<VecDeque<([i64; 4], V)>, BTreeMap<[i64; 4], V>> next to
//! Copy fields (Result<[u64; 3], u64>, [u64; 5]); the btree IntoIter drops get their own rsc4_mapdrop_d-style fn.
//! Fn pointers only; codegen-units 2 for the lib.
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

macro_rules! vd { ($e:ty) => {
    black_box(VecDeque::<$e>::insert_mut as for<'a> fn(&'a mut VecDeque<$e>, usize, $e) -> &'a mut $e);
    black_box(VecDeque::<$e>::insert as fn(&mut VecDeque<$e>, usize, $e));
    black_box(VecDeque::<$e>::push_back as fn(&mut VecDeque<$e>, $e));
    black_box(VecDeque::<$e>::push_front as fn(&mut VecDeque<$e>, $e));
    dp!(VecDeque<$e>);
}; }
pub type Va = (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>);
pub type Vb = (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>);
pub type Ra = Result<VecDeque<([i64; 4], Va)>, BTreeMap<[i64; 4], Va>>;
pub type Rb = Result<VecDeque<([i64; 4], Vb)>, BTreeMap<[i64; 4], Vb>>;
pub type Ea = (Result<[u64; 3], u64>, (Ra, [u64; 5]));
pub type Eb = (Result<[u64; 3], u64>, [u64; 5], Rb);

/// Va glue: VecDeque<([i64; 4], Va)>::drop, its Dropper, the btree IntoIter drop
#[inline(never)] pub fn ga() {
    dp!(VecDeque<([i64; 4], Va)>, Ra, Ea, (Ra, [u64; 5]), Va, Vec<([i64; 4], Va)>);
}
/// Va btree IntoIter drop (rsc4_mapdrop_d v9 recipe)
#[inline(never)] pub fn ia() {
    dp!(btree_map::IntoIter<[i64; 4], Va>);
    nx!(btree_map::IntoIter<[i64; 4], Va>, ([i64; 4], Va));
    nb!(btree_map::IntoIter<[i64; 4], Va>, ([i64; 4], Va));
    inner!([u64; 4], ());
    inner!((), ());
}
#[inline(never)] pub fn ma() { mapops!(u64, Ea); }
#[inline(never)] pub fn ma2() { mapops!(i64, Ea); }
#[inline(never)] pub fn va() { vd!(Ea); }
/// Vb glue
#[inline(never)] pub fn gb() {
    dp!(VecDeque<([i64; 4], Vb)>, Rb, Eb, ([u64; 5], Rb), Vb, Vec<([i64; 4], Vb)>);
}
/// Vb btree IntoIter drop (rsc4_mapdrop_d recipe)
#[inline(never)] pub fn ib() {
    dp!(btree_map::IntoIter<[i64; 4], Vb>);
    nx!(btree_map::IntoIter<[i64; 4], Vb>, ([i64; 4], Vb));
    nb!(btree_map::IntoIter<[i64; 4], Vb>, ([i64; 4], Vb));
    inner!([u64; 4], [u64; 9]);
    inner!([u64; 9], ());
}
#[inline(never)] pub fn mb() { mapops!(u64, Eb); }
#[inline(never)] pub fn mb2() { mapops!(i64, Eb); }
#[inline(never)] pub fn vb() {
    black_box(VecDeque::<Eb>::insert as fn(&mut VecDeque<Eb>, usize, Eb));
    black_box(VecDeque::<Eb>::insert_mut as for<'a> fn(&'a mut VecDeque<Eb>, usize, Eb) -> &'a mut Eb);
    dp!(Eb);
}

pub fn run_all(n: usize) -> usize {
    ga(); ia(); ma(); ma2(); va(); gb(); ib(); mb(); mb2(); vb();
    n
}
