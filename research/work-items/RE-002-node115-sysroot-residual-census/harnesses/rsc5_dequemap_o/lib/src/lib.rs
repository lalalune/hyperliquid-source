#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! dequemap round 5 (o): VecDeque insert_mut/insert whose unwind path drops a 72-byte element with a String at +8
//! and a Result<VecDeque<(K2, V2)>, BTreeMap<K2, V2>> at +0x20 (K2/V2 over u64 and [u8; 32]/[u64; 4], 40-byte pairs).
//! Elements (u64, (String, R2, u64)) and ((u64, (String, R2)), u64) with the matching BTreeMap<u64, V> operations,
//! value drops and inner IntoIter next context (the rsc4_l1glue_rv3 group-E recipe with the String/R2 fields at the
//! #115 offsets). Inner keys are nested 1-tuples so each context owns its inner maps. Fn pointers only.
use core::hint::black_box;
use core::ptr::drop_in_place;
use std::collections::{btree_map, BTreeMap, VecDeque};
pub type R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;

macro_rules! grp { ($k:ty, $v:ty, $k2:ty, $v2:ty) => {
    black_box(BTreeMap::<$k, $v>::insert as fn(&mut BTreeMap<$k, $v>, $k, $v) -> Option<$v>);
    black_box(btree_map::VacantEntry::<'static, $k, $v>::insert_entry as fn(btree_map::VacantEntry<'static, $k, $v>, $v) -> btree_map::OccupiedEntry<'static, $k, $v>);
    black_box(btree_map::VacantEntry::<'static, $k, $v>::insert as fn(btree_map::VacantEntry<'static, $k, $v>, $v) -> &'static mut $v);
    black_box(BTreeMap::<$k, $v>::remove::<$k> as fn(&mut BTreeMap<$k, $v>, &$k) -> Option<$v>);
    black_box(<BTreeMap<$k, $v> as FromIterator<($k, $v)>>::from_iter::<Vec<($k, $v)>> as fn(Vec<($k, $v)>) -> BTreeMap<$k, $v>);
    black_box(VecDeque::<($k, $v)>::insert_mut as for<'a> fn(&'a mut VecDeque<($k, $v)>, usize, ($k, $v)) -> &'a mut ($k, $v));
    black_box(VecDeque::<($k, $v)>::insert as fn(&mut VecDeque<($k, $v)>, usize, ($k, $v)));
    black_box(drop_in_place::<$v> as unsafe fn(*mut $v));
    black_box(drop_in_place::<($k, $v)> as unsafe fn(*mut ($k, $v)));
    black_box(<btree_map::IntoIter<$k2, $v2> as Iterator>::next as fn(&mut btree_map::IntoIter<$k2, $v2>) -> Option<($k2, $v2)>);
}; }
macro_rules! grp2 { ($e:ty, $k2:ty, $v2:ty) => {
    black_box(VecDeque::<$e>::insert_mut as for<'a> fn(&'a mut VecDeque<$e>, usize, $e) -> &'a mut $e);
    black_box(VecDeque::<$e>::insert as fn(&mut VecDeque<$e>, usize, $e));
    black_box(drop_in_place::<$e> as unsafe fn(*mut $e));
    black_box(<btree_map::IntoIter<$k2, $v2> as Iterator>::next as fn(&mut btree_map::IntoIter<$k2, $v2>) -> Option<($k2, $v2)>);
}; }
/// (u64, (String, R<u64, [u8; 32]>, u64))
#[inline(never)]
pub fn a0() { grp!(u64, (String, R<(((((((((((((((((((((((((((((((((((((((((((((u64,),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), [u8; 32]>, u64), (((((((((((((((((((((((((((((((((((((((((((((u64,),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), [u8; 32]); }
/// ((u64, (String, R<u64, [u8; 32]>)), u64)
#[inline(never)]
pub fn b0() { grp2!(((u64, (String, R<(((((((((((((((((((((((((((((((((((((((((((((((u64,),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), [u8; 32]>)), u64), (((((((((((((((((((((((((((((((((((((((((((((((u64,),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), [u8; 32]); }
/// (u64, (String, R<u64, [u64; 4]>, u64))
#[inline(never)]
pub fn a1() { grp!(u64, (String, R<(((((((((((((((((((((((((((((((((((((((((((((((((u64,),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), [u64; 4]>, u64), (((((((((((((((((((((((((((((((((((((((((((((((((u64,),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), [u64; 4]); }
/// ((u64, (String, R<u64, [u64; 4]>)), u64)
#[inline(never)]
pub fn b1() { grp2!(((u64, (String, R<(((((((((((((((((((((((((((((((((((((((((((((((((((u64,),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), [u64; 4]>)), u64), (((((((((((((((((((((((((((((((((((((((((((((((((((u64,),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), [u64; 4]); }
/// (u64, (String, R<[u8; 32], u64>, u64))
#[inline(never)]
pub fn a2() { grp!(u64, (String, R<((((((((((((((((((((((((((((((((((((((((((((((((((((([u8; 32],),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), u64>, u64), ((((((((((((((((((((((((((((((((((((((((((((((((((((([u8; 32],),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), u64); }
/// ((u64, (String, R<[u8; 32], u64>)), u64)
#[inline(never)]
pub fn b2() { grp2!(((u64, (String, R<((((((((((((((((((((((((((((((((((((((((((((((((((((((([u8; 32],),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), u64>)), u64), ((((((((((((((((((((((((((((((((((((((((((((((((((((((([u8; 32],),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), u64); }
/// (u64, (String, R<[u64; 4], u64>, u64))
#[inline(never)]
pub fn a3() { grp!(u64, (String, R<((((((((((((((((((((((((((((((((((((((((((((((((((((((((([u64; 4],),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), u64>, u64), ((((((((((((((((((((((((((((((((((((((((((((((((((((((((([u64; 4],),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), u64); }
/// ((u64, (String, R<[u64; 4], u64>)), u64)
#[inline(never)]
pub fn b3() { grp2!(((u64, (String, R<((((((((((((((((((((((((((((((((((((((((((((((((((((((((((([u64; 4],),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), u64>)), u64), ((((((((((((((((((((((((((((((((((((((((((((((((((((((((((([u64; 4],),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),),), u64); }
pub fn run_all(_n: usize) {
    a0();
    b0();
    a1();
    b1();
    a2();
    b2();
    a3();
    b3();
}
