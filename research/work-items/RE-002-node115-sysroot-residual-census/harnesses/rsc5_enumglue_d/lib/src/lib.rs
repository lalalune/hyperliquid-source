#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, clippy::type_complexity)]
//! enumglue round 5 (d): BTreeMap<NonZeroU64 | i64, V> contexts sharing one V (insert, VacantEntry::insert_entry/insert, remove, from_iter, VecDeque::insert_mut, V and (K, V) drops) for V = (Result<VecDeque<([u64; 4], V72)>, BTreeMap<[u64; 4], V72>>, [u64; 2]), V72 = (Result<VecDeque<(u64, [u32; 5])>, BTreeMap<u64, [u32; 5]>>, [u64; 5]); inner map drop/IntoIter::next/next_back address-taken; default CGU
use core::hint::black_box;
use core::ptr::drop_in_place;
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::num::{NonZeroI64, NonZeroU64, NonZeroU32, NonZeroI32};
pub type R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;


/// 
#[inline(never)]
pub fn d0() {
    black_box(BTreeMap::<NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>::insert as fn(&mut BTreeMap<NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>, NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])) -> Option<(R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>::insert_entry as fn(btree_map::VacantEntry<'static, NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])) -> btree_map::OccupiedEntry<'static, NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>::insert as fn(btree_map::VacantEntry<'static, NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])) -> &'static mut (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]));
    black_box(BTreeMap::<NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>::remove::<NonZeroU64> as fn(&mut BTreeMap<NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>, &NonZeroU64) -> Option<(R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>);
    black_box(<BTreeMap<NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])> as FromIterator<(NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))>>::from_iter::<Vec<(NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))>> as fn(Vec<(NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))>) -> BTreeMap<NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>);
    black_box(VecDeque::<(NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))>, usize, (NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))) -> &'a mut (NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])));
    black_box(drop_in_place::<(R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])> as unsafe fn(*mut (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])));
    black_box(drop_in_place::<(NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))> as unsafe fn(*mut (NonZeroU64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))));
    black_box(drop_in_place::<BTreeMap<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>> as unsafe fn(*mut BTreeMap<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>));
    black_box(<btree_map::IntoIter<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])> as Iterator>::next as fn(&mut btree_map::IntoIter<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>) -> Option<((([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5]))>);
    black_box(<btree_map::IntoIter<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>) -> Option<((([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5]))>);
    black_box(drop_in_place::<BTreeMap<((u64,),), [u32; 5]>> as unsafe fn(*mut BTreeMap<((u64,),), [u32; 5]>));
    black_box(<btree_map::IntoIter<((u64,),), [u32; 5]> as Iterator>::next as fn(&mut btree_map::IntoIter<((u64,),), [u32; 5]>) -> Option<(((u64,),), [u32; 5])>);
    black_box(<btree_map::IntoIter<((u64,),), [u32; 5]> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<((u64,),), [u32; 5]>) -> Option<(((u64,),), [u32; 5])>);
}

/// 
#[inline(never)]
pub fn d1() {
    black_box(BTreeMap::<i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>::insert as fn(&mut BTreeMap<i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>, i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])) -> Option<(R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>::insert_entry as fn(btree_map::VacantEntry<'static, i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])) -> btree_map::OccupiedEntry<'static, i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>::insert as fn(btree_map::VacantEntry<'static, i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])) -> &'static mut (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]));
    black_box(BTreeMap::<i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>::remove::<i64> as fn(&mut BTreeMap<i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>, &i64) -> Option<(R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>);
    black_box(<BTreeMap<i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])> as FromIterator<(i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))>>::from_iter::<Vec<(i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))>> as fn(Vec<(i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))>) -> BTreeMap<i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])>);
    black_box(VecDeque::<(i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))>, usize, (i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))) -> &'a mut (i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])));
    black_box(drop_in_place::<(R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])> as unsafe fn(*mut (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2])));
    black_box(drop_in_place::<(i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))> as unsafe fn(*mut (i64, (R<(([u64; 4],),), (R<((u64,),), [u32; 5]>, [u64; 5])>, [u64; 2]))));
}

pub fn run_all(_n: usize) {
    d0();
    d1();
}
