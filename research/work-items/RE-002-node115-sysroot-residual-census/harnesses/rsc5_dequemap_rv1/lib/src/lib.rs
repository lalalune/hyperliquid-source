#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! dequemap reviewer probe rv1: 104-byte VecDeque elements whose insert_mut unwind path drops one
//! capacity-niche R = Result<VecDeque<([i64; 4], V)>, BTreeMap<[i64; 4], V>> field (V a pair of
//! Result<VecDeque<E>, BTreeMap<K2, V2>>), aimed at +0x20 (Va) or +0x48 (Vb) by several Copy-field spellings.
//! Each element gets insert_mut/insert and its own drops, plus VecDeque<([i64; 4], V)> drop, the
//! btree IntoIter drop and inner-map IntoIter next/next_back context. Fn pointers only; codegen-units 2 for the lib.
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
macro_rules! vd { ($e:ty) => {
    black_box(VecDeque::<$e>::insert_mut as for<'a> fn(&'a mut VecDeque<$e>, usize, $e) -> &'a mut $e);
    black_box(VecDeque::<$e>::insert as fn(&mut VecDeque<$e>, usize, $e));
    dp!($e, VecDeque<$e>);
}; }
pub type R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;
/// 0x452dd80 / 0x393b100 value pair
pub type Va = (Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>, Result<VecDeque<()>, BTreeMap<(), ()>>);
/// 0x452ef20 / 0x393cba0 value pair
pub type Vb = (Result<VecDeque<[u64; 13]>, BTreeMap<[u64; 4], [u64; 9]>>, Result<VecDeque<[u64; 9]>, BTreeMap<[u64; 9], ()>>);
pub type Ra = R<[i64; 4], Va>;
pub type Rb = R<[i64; 4], Vb>;

#[inline(never)] pub fn ga() {
    dp!(Ra, VecDeque<([i64; 4], Va)>, btree_map::IntoIter<[i64; 4], Va>, Va);
    inner!([i64; 4], Va); inner!([u64; 4], ()); inner!((), ());
}
#[inline(never)] pub fn gb() {
    dp!(Rb, VecDeque<([i64; 4], Vb)>, btree_map::IntoIter<[i64; 4], Vb>, Vb);
    inner!([i64; 4], Vb); inner!([u64; 4], [u64; 9]); inner!([u64; 9], ());
}
/// R at +0x20 candidates (0x454a430 -> 0x4530f10)
#[inline(never)] pub fn a0() { vd!((Result<[u64; 3], u64>, Ra, [u64; 5])); }
#[inline(never)] pub fn a1() { vd!(([u64; 4], Ra, [u64; 5])); }
#[inline(never)] pub fn a2() { vd!(([u64; 4], (Ra, [u64; 5]))); }
#[inline(never)] pub fn a3() { vd!((Result<[u64; 3], u64>, (Ra, [u64; 5]))); }
/// R at +0x48 candidates (0x454e530 -> 0x4532890)
#[inline(never)] pub fn b0() { vd!((Result<[u64; 3], u64>, [u64; 5], Rb)); }
#[inline(never)] pub fn b1() { vd!(([u64; 9], Rb)); }
#[inline(never)] pub fn b2() { vd!((Result<[u64; 3], u64>, ([u64; 5], Rb))); }
#[inline(never)] pub fn b3() { vd!(([u64; 4], [u64; 5], Rb)); }

pub fn run_all(_n: usize) {
    ga(); gb(); a0(); a1(); a2(); a3(); b0(); b1(); b2(); b3();
}
