#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! reviewer probe for rsc4 l1glue: K -> (Result<VecDeque<(A, B)>, BTreeMap<A, B>>, Result<VecDeque<(C, D)>, BTreeMap<C, D>>, [u64; 12])
//! with 16-byte (A, B) and 40-byte (C, D) inner elements (the 168-byte element of #115 glue 0x24b5e20), same
//! fn-pointer context recipe as rsc4_l1glue_f. No harness closure or comparator enters a std generic argument.
use core::hint::black_box;
use core::ptr::drop_in_place;
use std::collections::{btree_map, BTreeMap, VecDeque};
pub type R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;

/// u64 / (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])
#[inline(never)]
pub fn c0() {
    black_box(BTreeMap::<u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])>::insert as fn(&mut BTreeMap<u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])>, u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])) -> Option<(R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])>::insert_entry as fn(btree_map::VacantEntry<'static, u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])>, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])) -> btree_map::OccupiedEntry<'static, u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])>::insert as fn(btree_map::VacantEntry<'static, u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])>, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])) -> &'static mut (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12]));
    black_box(BTreeMap::<u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])>::remove::<u64> as fn(&mut BTreeMap<u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])>, &u64) -> Option<(R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])>);
    black_box(<BTreeMap<u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])> as FromIterator<(u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12]))>>::from_iter::<Vec<(u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12]))>> as fn(Vec<(u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12]))>) -> BTreeMap<u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])>);
    black_box(VecDeque::<(u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12]))>, usize, (u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12]))) -> &'a mut (u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])));
    black_box(VecDeque::<(u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12]))>::insert as fn(&mut VecDeque<(u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12]))>, usize, (u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12]))));
    black_box(drop_in_place::<(R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])> as unsafe fn(*mut (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])));
    black_box(drop_in_place::<(u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12]))> as unsafe fn(*mut (u64, (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12]))));
    black_box(<btree_map::IntoIter<u32, u64> as Iterator>::next as fn(&mut btree_map::IntoIter<u32, u64>) -> Option<(u32, u64)>);
    black_box(<btree_map::IntoIter<u32, [u64; 4]> as Iterator>::next as fn(&mut btree_map::IntoIter<u32, [u64; 4]>) -> Option<(u32, [u64; 4])>);
}

/// u64 / (R<u32, u64>, R<[u64; 4], u32>, [u64; 12])
#[inline(never)]
pub fn c1() {
    black_box(BTreeMap::<u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])>::insert as fn(&mut BTreeMap<u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])>, u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])) -> Option<(R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])>::insert_entry as fn(btree_map::VacantEntry<'static, u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])>, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])) -> btree_map::OccupiedEntry<'static, u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])>::insert as fn(btree_map::VacantEntry<'static, u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])>, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])) -> &'static mut (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12]));
    black_box(BTreeMap::<u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])>::remove::<u64> as fn(&mut BTreeMap<u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])>, &u64) -> Option<(R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])>);
    black_box(<BTreeMap<u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])> as FromIterator<(u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12]))>>::from_iter::<Vec<(u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12]))>> as fn(Vec<(u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12]))>) -> BTreeMap<u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])>);
    black_box(VecDeque::<(u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12]))>, usize, (u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12]))) -> &'a mut (u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])));
    black_box(VecDeque::<(u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12]))>::insert as fn(&mut VecDeque<(u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12]))>, usize, (u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12]))));
    black_box(drop_in_place::<(R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])> as unsafe fn(*mut (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12])));
    black_box(drop_in_place::<(u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12]))> as unsafe fn(*mut (u64, (R<(u32,), u64>, R<([u64; 4],), u32>, [u64; 12]))));
    black_box(<btree_map::IntoIter<(u32,), u64> as Iterator>::next as fn(&mut btree_map::IntoIter<(u32,), u64>) -> Option<((u32,), u64)>);
    black_box(<btree_map::IntoIter<([u64; 4],), u32> as Iterator>::next as fn(&mut btree_map::IntoIter<([u64; 4],), u32>) -> Option<(([u64; 4],), u32)>);
}

/// u64 / (R<u64, u32>, R<u32, [u64; 4]>, [u64; 12])
#[inline(never)]
pub fn c2() {
    black_box(BTreeMap::<u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])>::insert as fn(&mut BTreeMap<u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])>, u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])) -> Option<(R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])>::insert_entry as fn(btree_map::VacantEntry<'static, u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])>, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])) -> btree_map::OccupiedEntry<'static, u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])>::insert as fn(btree_map::VacantEntry<'static, u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])>, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])) -> &'static mut (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12]));
    black_box(BTreeMap::<u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])>::remove::<u64> as fn(&mut BTreeMap<u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])>, &u64) -> Option<(R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])>);
    black_box(<BTreeMap<u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])> as FromIterator<(u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12]))>>::from_iter::<Vec<(u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12]))>> as fn(Vec<(u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12]))>) -> BTreeMap<u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])>);
    black_box(VecDeque::<(u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12]))>, usize, (u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12]))) -> &'a mut (u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])));
    black_box(VecDeque::<(u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12]))>::insert as fn(&mut VecDeque<(u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12]))>, usize, (u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12]))));
    black_box(drop_in_place::<(R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])> as unsafe fn(*mut (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12])));
    black_box(drop_in_place::<(u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12]))> as unsafe fn(*mut (u64, (R<((u64,),), u32>, R<((u32,),), [u64; 4]>, [u64; 12]))));
    black_box(<btree_map::IntoIter<((u64,),), u32> as Iterator>::next as fn(&mut btree_map::IntoIter<((u64,),), u32>) -> Option<(((u64,),), u32)>);
    black_box(<btree_map::IntoIter<((u32,),), [u64; 4]> as Iterator>::next as fn(&mut btree_map::IntoIter<((u32,),), [u64; 4]>) -> Option<(((u32,),), [u64; 4])>);
}

/// u64 / (R<u64, u32>, R<[u64; 4], u32>, [u64; 12])
#[inline(never)]
pub fn c3() {
    black_box(BTreeMap::<u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])>::insert as fn(&mut BTreeMap<u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])>, u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])) -> Option<(R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])>::insert_entry as fn(btree_map::VacantEntry<'static, u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])>, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])) -> btree_map::OccupiedEntry<'static, u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])>::insert as fn(btree_map::VacantEntry<'static, u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])>, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])) -> &'static mut (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12]));
    black_box(BTreeMap::<u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])>::remove::<u64> as fn(&mut BTreeMap<u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])>, &u64) -> Option<(R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])>);
    black_box(<BTreeMap<u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])> as FromIterator<(u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12]))>>::from_iter::<Vec<(u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12]))>> as fn(Vec<(u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12]))>) -> BTreeMap<u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])>);
    black_box(VecDeque::<(u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12]))>, usize, (u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12]))) -> &'a mut (u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])));
    black_box(VecDeque::<(u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12]))>::insert as fn(&mut VecDeque<(u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12]))>, usize, (u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12]))));
    black_box(drop_in_place::<(R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])> as unsafe fn(*mut (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12])));
    black_box(drop_in_place::<(u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12]))> as unsafe fn(*mut (u64, (R<(((u64,),),), u32>, R<((([u64; 4],),),), u32>, [u64; 12]))));
    black_box(<btree_map::IntoIter<(((u64,),),), u32> as Iterator>::next as fn(&mut btree_map::IntoIter<(((u64,),),), u32>) -> Option<((((u64,),),), u32)>);
    black_box(<btree_map::IntoIter<((([u64; 4],),),), u32> as Iterator>::next as fn(&mut btree_map::IntoIter<((([u64; 4],),),), u32>) -> Option<(((([u64; 4],),),), u32)>);
}

/// i64 / (R<u32, u64>, R<u32, [u64; 4]>, [u64; 12])
#[inline(never)]
pub fn c4() {
    black_box(BTreeMap::<i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])>::insert as fn(&mut BTreeMap<i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])>, i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])) -> Option<(R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])>::insert_entry as fn(btree_map::VacantEntry<'static, i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])>, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])) -> btree_map::OccupiedEntry<'static, i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])>::insert as fn(btree_map::VacantEntry<'static, i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])>, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])) -> &'static mut (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12]));
    black_box(BTreeMap::<i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])>::remove::<i64> as fn(&mut BTreeMap<i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])>, &i64) -> Option<(R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])>);
    black_box(<BTreeMap<i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])> as FromIterator<(i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12]))>>::from_iter::<Vec<(i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12]))>> as fn(Vec<(i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12]))>) -> BTreeMap<i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])>);
    black_box(VecDeque::<(i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12]))>, usize, (i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12]))) -> &'a mut (i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])));
    black_box(VecDeque::<(i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12]))>::insert as fn(&mut VecDeque<(i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12]))>, usize, (i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12]))));
    black_box(drop_in_place::<(R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])> as unsafe fn(*mut (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12])));
    black_box(drop_in_place::<(i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12]))> as unsafe fn(*mut (i64, (R<((((u32,),),),), u64>, R<((((u32,),),),), [u64; 4]>, [u64; 12]))));
    black_box(<btree_map::IntoIter<((((u32,),),),), u64> as Iterator>::next as fn(&mut btree_map::IntoIter<((((u32,),),),), u64>) -> Option<(((((u32,),),),), u64)>);
    black_box(<btree_map::IntoIter<((((u32,),),),), [u64; 4]> as Iterator>::next as fn(&mut btree_map::IntoIter<((((u32,),),),), [u64; 4]>) -> Option<(((((u32,),),),), [u64; 4])>);
}

/// i64 / (R<u32, u64>, R<[u64; 4], u32>, [u64; 12])
#[inline(never)]
pub fn c5() {
    black_box(BTreeMap::<i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])>::insert as fn(&mut BTreeMap<i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])>, i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])) -> Option<(R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])>::insert_entry as fn(btree_map::VacantEntry<'static, i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])>, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])) -> btree_map::OccupiedEntry<'static, i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])>::insert as fn(btree_map::VacantEntry<'static, i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])>, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])) -> &'static mut (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12]));
    black_box(BTreeMap::<i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])>::remove::<i64> as fn(&mut BTreeMap<i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])>, &i64) -> Option<(R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])>);
    black_box(<BTreeMap<i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])> as FromIterator<(i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12]))>>::from_iter::<Vec<(i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12]))>> as fn(Vec<(i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12]))>) -> BTreeMap<i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])>);
    black_box(VecDeque::<(i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12]))>, usize, (i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12]))) -> &'a mut (i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])));
    black_box(VecDeque::<(i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12]))>::insert as fn(&mut VecDeque<(i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12]))>, usize, (i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12]))));
    black_box(drop_in_place::<(R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])> as unsafe fn(*mut (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12])));
    black_box(drop_in_place::<(i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12]))> as unsafe fn(*mut (i64, (R<(((((u32,),),),),), u64>, R<((((([u64; 4],),),),),), u32>, [u64; 12]))));
    black_box(<btree_map::IntoIter<(((((u32,),),),),), u64> as Iterator>::next as fn(&mut btree_map::IntoIter<(((((u32,),),),),), u64>) -> Option<((((((u32,),),),),), u64)>);
    black_box(<btree_map::IntoIter<((((([u64; 4],),),),),), u32> as Iterator>::next as fn(&mut btree_map::IntoIter<((((([u64; 4],),),),),), u32>) -> Option<(((((([u64; 4],),),),),), u32)>);
}

/// i64 / (R<u64, u32>, R<u32, [u64; 4]>, [u64; 12])
#[inline(never)]
pub fn c6() {
    black_box(BTreeMap::<i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])>::insert as fn(&mut BTreeMap<i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])>, i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])) -> Option<(R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])>::insert_entry as fn(btree_map::VacantEntry<'static, i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])>, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])) -> btree_map::OccupiedEntry<'static, i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])>::insert as fn(btree_map::VacantEntry<'static, i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])>, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])) -> &'static mut (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12]));
    black_box(BTreeMap::<i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])>::remove::<i64> as fn(&mut BTreeMap<i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])>, &i64) -> Option<(R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])>);
    black_box(<BTreeMap<i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])> as FromIterator<(i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12]))>>::from_iter::<Vec<(i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12]))>> as fn(Vec<(i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12]))>) -> BTreeMap<i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])>);
    black_box(VecDeque::<(i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12]))>, usize, (i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12]))) -> &'a mut (i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])));
    black_box(VecDeque::<(i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12]))>::insert as fn(&mut VecDeque<(i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12]))>, usize, (i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12]))));
    black_box(drop_in_place::<(R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])> as unsafe fn(*mut (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12])));
    black_box(drop_in_place::<(i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12]))> as unsafe fn(*mut (i64, (R<((((((u64,),),),),),), u32>, R<((((((u32,),),),),),), [u64; 4]>, [u64; 12]))));
    black_box(<btree_map::IntoIter<((((((u64,),),),),),), u32> as Iterator>::next as fn(&mut btree_map::IntoIter<((((((u64,),),),),),), u32>) -> Option<(((((((u64,),),),),),), u32)>);
    black_box(<btree_map::IntoIter<((((((u32,),),),),),), [u64; 4]> as Iterator>::next as fn(&mut btree_map::IntoIter<((((((u32,),),),),),), [u64; 4]>) -> Option<(((((((u32,),),),),),), [u64; 4])>);
}

/// i64 / (R<u64, u32>, R<[u64; 4], u32>, [u64; 12])
#[inline(never)]
pub fn c7() {
    black_box(BTreeMap::<i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])>::insert as fn(&mut BTreeMap<i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])>, i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])) -> Option<(R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])>::insert_entry as fn(btree_map::VacantEntry<'static, i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])>, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])) -> btree_map::OccupiedEntry<'static, i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])>::insert as fn(btree_map::VacantEntry<'static, i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])>, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])) -> &'static mut (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12]));
    black_box(BTreeMap::<i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])>::remove::<i64> as fn(&mut BTreeMap<i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])>, &i64) -> Option<(R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])>);
    black_box(<BTreeMap<i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])> as FromIterator<(i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12]))>>::from_iter::<Vec<(i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12]))>> as fn(Vec<(i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12]))>) -> BTreeMap<i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])>);
    black_box(VecDeque::<(i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12]))>, usize, (i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12]))) -> &'a mut (i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])));
    black_box(VecDeque::<(i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12]))>::insert as fn(&mut VecDeque<(i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12]))>, usize, (i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12]))));
    black_box(drop_in_place::<(R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])> as unsafe fn(*mut (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12])));
    black_box(drop_in_place::<(i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12]))> as unsafe fn(*mut (i64, (R<(((((((u64,),),),),),),), u32>, R<((((((([u64; 4],),),),),),),), u32>, [u64; 12]))));
    black_box(<btree_map::IntoIter<(((((((u64,),),),),),),), u32> as Iterator>::next as fn(&mut btree_map::IntoIter<(((((((u64,),),),),),),), u32>) -> Option<((((((((u64,),),),),),),), u32)>);
    black_box(<btree_map::IntoIter<((((((([u64; 4],),),),),),),), u32> as Iterator>::next as fn(&mut btree_map::IntoIter<((((((([u64; 4],),),),),),),), u32>) -> Option<(((((((([u64; 4],),),),),),),), u32)>);
}

#[inline(never)]
pub fn run_all(_n: usize) {
    c0();
    c1();
    c2();
    c3();
    c4();
    c5();
    c6();
    c7();
}
