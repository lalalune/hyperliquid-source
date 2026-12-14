#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! rsc4 l1glue: std-only BTreeMap / VecDeque instantiations over values holding
//! Result<VecDeque<(K2, V2)>, BTreeMap<K2, V2>> (the layout and drop glue of a two-variant deque-or-map enum)
//! in std tuples. Taken through fn pointers only, so no harness closure or comparator enters a std generic
//! argument. Inner key types are nested 1-tuples (layout-identical) so each context owns its inner map.
use core::hint::black_box;
use core::ptr::drop_in_place;
use std::collections::{btree_map, BTreeMap, VecDeque};
#[allow(unused_imports)]
use std::num::{NonZeroI64, NonZeroU64, NonZeroU32, NonZeroI32};
pub type R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;

/// NonZeroU64 / (R<u64, [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]): ins,iee,ve,rm,coll,vdm,vdi,dv,dkv,next
#[inline(never)]
pub fn c0_0() {
    black_box(BTreeMap::<NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert as fn(&mut BTreeMap<NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> Option<(R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert_entry as fn(btree_map::VacantEntry<'static, NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> btree_map::OccupiedEntry<'static, NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert as fn(btree_map::VacantEntry<'static, NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> &'static mut (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]));
    black_box(BTreeMap::<NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::remove::<NonZeroU64> as fn(&mut BTreeMap<NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, &NonZeroU64) -> Option<(R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(<BTreeMap<NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])> as FromIterator<(NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>>::from_iter::<Vec<(NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>> as fn(Vec<(NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>) -> BTreeMap<NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(VecDeque::<(NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>, usize, (NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))) -> &'a mut (NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])));
    black_box(VecDeque::<(NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>::insert as fn(&mut VecDeque<(NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>, usize, (NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))));
    black_box(drop_in_place::<(R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])> as unsafe fn(*mut (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])));
    black_box(drop_in_place::<(NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))> as unsafe fn(*mut (NonZeroU64, (R<(u64,), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))));
    black_box(<btree_map::IntoIter<(u64,), [u64; 2]> as Iterator>::next as fn(&mut btree_map::IntoIter<(u64,), [u64; 2]>) -> Option<((u64,), [u64; 2])>);
}

/// NonZeroI64 / (R<u64, [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]): ins,iee,ve,rm,coll,vdm,vdi,dv,dkv,next
#[inline(never)]
pub fn c1_0() {
    black_box(BTreeMap::<NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert as fn(&mut BTreeMap<NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> Option<(R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert_entry as fn(btree_map::VacantEntry<'static, NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> btree_map::OccupiedEntry<'static, NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert as fn(btree_map::VacantEntry<'static, NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> &'static mut (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]));
    black_box(BTreeMap::<NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::remove::<NonZeroI64> as fn(&mut BTreeMap<NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, &NonZeroI64) -> Option<(R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(<BTreeMap<NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])> as FromIterator<(NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>>::from_iter::<Vec<(NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>> as fn(Vec<(NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>) -> BTreeMap<NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(VecDeque::<(NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>, usize, (NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))) -> &'a mut (NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])));
    black_box(VecDeque::<(NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>::insert as fn(&mut VecDeque<(NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>, usize, (NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))));
    black_box(drop_in_place::<(R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])> as unsafe fn(*mut (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])));
    black_box(drop_in_place::<(NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))> as unsafe fn(*mut (NonZeroI64, (R<((u64,),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))));
    black_box(<btree_map::IntoIter<((u64,),), [u64; 2]> as Iterator>::next as fn(&mut btree_map::IntoIter<((u64,),), [u64; 2]>) -> Option<(((u64,),), [u64; 2])>);
}

/// i64 / (R<u64, [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]): ins,iee,ve,rm,coll,vdm,vdi,dv,dkv,next
#[inline(never)]
pub fn c2_0() {
    black_box(BTreeMap::<i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert as fn(&mut BTreeMap<i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> Option<(R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert_entry as fn(btree_map::VacantEntry<'static, i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> btree_map::OccupiedEntry<'static, i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert as fn(btree_map::VacantEntry<'static, i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> &'static mut (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]));
    black_box(BTreeMap::<i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::remove::<i64> as fn(&mut BTreeMap<i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, &i64) -> Option<(R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(<BTreeMap<i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])> as FromIterator<(i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>>::from_iter::<Vec<(i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>> as fn(Vec<(i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>) -> BTreeMap<i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(VecDeque::<(i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>, usize, (i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))) -> &'a mut (i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])));
    black_box(VecDeque::<(i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>::insert as fn(&mut VecDeque<(i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>, usize, (i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))));
    black_box(drop_in_place::<(R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])> as unsafe fn(*mut (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])));
    black_box(drop_in_place::<(i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))> as unsafe fn(*mut (i64, (R<(((u64,),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))));
    black_box(<btree_map::IntoIter<(((u64,),),), [u64; 2]> as Iterator>::next as fn(&mut btree_map::IntoIter<(((u64,),),), [u64; 2]>) -> Option<((((u64,),),), [u64; 2])>);
}

/// u64 / (R<u64, [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]): ins,iee,ve,rm,coll,vdm,vdi,dv,dkv,next
#[inline(never)]
pub fn c3_0() {
    black_box(BTreeMap::<u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert as fn(&mut BTreeMap<u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> Option<(R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert_entry as fn(btree_map::VacantEntry<'static, u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> btree_map::OccupiedEntry<'static, u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert as fn(btree_map::VacantEntry<'static, u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> &'static mut (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]));
    black_box(BTreeMap::<u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::remove::<u64> as fn(&mut BTreeMap<u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, &u64) -> Option<(R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(<BTreeMap<u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])> as FromIterator<(u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>>::from_iter::<Vec<(u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>> as fn(Vec<(u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>) -> BTreeMap<u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
    black_box(VecDeque::<(u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>, usize, (u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))) -> &'a mut (u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])));
    black_box(VecDeque::<(u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>::insert as fn(&mut VecDeque<(u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>, usize, (u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))));
    black_box(drop_in_place::<(R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])> as unsafe fn(*mut (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])));
    black_box(drop_in_place::<(u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))> as unsafe fn(*mut (u64, (R<((((u64,),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))));
    black_box(<btree_map::IntoIter<((((u64,),),),), [u64; 2]> as Iterator>::next as fn(&mut btree_map::IntoIter<((((u64,),),),), [u64; 2]>) -> Option<(((((u64,),),),), [u64; 2])>);
}

/// NonZeroI64 / (R<u64, [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]): iee
#[inline(never)]
pub fn c4_0() {
    black_box(btree_map::VacantEntry::<'static, NonZeroI64, (R<(((((u64,),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::insert_entry as fn(btree_map::VacantEntry<'static, NonZeroI64, (R<(((((u64,),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, (R<(((((u64,),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])) -> btree_map::OccupiedEntry<'static, NonZeroI64, (R<(((((u64,),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
}

/// NonZeroI64 / (R<u64, [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]): rm
#[inline(never)]
pub fn c4_1() {
    black_box(BTreeMap::<NonZeroI64, (R<((((((u64,),),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>::remove::<NonZeroI64> as fn(&mut BTreeMap<NonZeroI64, (R<((((((u64,),),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, &NonZeroI64) -> Option<(R<((((((u64,),),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
}

/// NonZeroI64 / (R<u64, [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]): coll
#[inline(never)]
pub fn c4_2() {
    black_box(<BTreeMap<NonZeroI64, (R<(((((((u64,),),),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])> as FromIterator<(NonZeroI64, (R<(((((((u64,),),),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>>::from_iter::<Vec<(NonZeroI64, (R<(((((((u64,),),),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>> as fn(Vec<(NonZeroI64, (R<(((((((u64,),),),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>) -> BTreeMap<NonZeroI64, (R<(((((((u64,),),),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>);
}

/// NonZeroI64 / (R<u64, [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]): vdm
#[inline(never)]
pub fn c4_3() {
    black_box(VecDeque::<(NonZeroI64, (R<((((((((u64,),),),),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(NonZeroI64, (R<((((((((u64,),),),),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))>, usize, (NonZeroI64, (R<((((((((u64,),),),),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]))) -> &'a mut (NonZeroI64, (R<((((((((u64,),),),),),),),), [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])));
}

/// NonZeroI64 / (R<u64, [u64; 2]>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2]): next
#[inline(never)]
pub fn c4_4() {
    black_box(<btree_map::IntoIter<(((((((((u64,),),),),),),),),), [u64; 2]> as Iterator>::next as fn(&mut btree_map::IntoIter<(((((((((u64,),),),),),),),),), [u64; 2]>) -> Option<((((((((((u64,),),),),),),),),), [u64; 2])>);
}

/// u64 / (R<[u8; 20], u64>, [u64; 2]): ins,iee,ve,rm,coll,vdm,dv,dkv,next
#[inline(never)]
pub fn c5_0() {
    black_box(BTreeMap::<u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])>::insert as fn(&mut BTreeMap<u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])>, u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])) -> Option<(R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])>::insert_entry as fn(btree_map::VacantEntry<'static, u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])>, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])) -> btree_map::OccupiedEntry<'static, u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])>::insert as fn(btree_map::VacantEntry<'static, u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])>, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])) -> &'static mut (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2]));
    black_box(BTreeMap::<u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])>::remove::<u64> as fn(&mut BTreeMap<u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])>, &u64) -> Option<(R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])>);
    black_box(<BTreeMap<u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])> as FromIterator<(u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2]))>>::from_iter::<Vec<(u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2]))>> as fn(Vec<(u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2]))>) -> BTreeMap<u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])>);
    black_box(VecDeque::<(u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2]))>, usize, (u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2]))) -> &'a mut (u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])));
    black_box(drop_in_place::<(R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])> as unsafe fn(*mut (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2])));
    black_box(drop_in_place::<(u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2]))> as unsafe fn(*mut (u64, (R<(((((((((([u8; 20],),),),),),),),),),), u64>, [u64; 2]))));
    black_box(<btree_map::IntoIter<(((((((((([u8; 20],),),),),),),),),),), u64> as Iterator>::next as fn(&mut btree_map::IntoIter<(((((((((([u8; 20],),),),),),),),),),), u64>) -> Option<((((((((((([u8; 20],),),),),),),),),),), u64)>);
}

/// i64 / (R<[u8; 20], u64>, [u64; 2]): ins,iee,ve,rm,coll,vdm,dv,dkv,next
#[inline(never)]
pub fn c6_0() {
    black_box(BTreeMap::<i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])>::insert as fn(&mut BTreeMap<i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])>, i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])) -> Option<(R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])>::insert_entry as fn(btree_map::VacantEntry<'static, i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])>, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])) -> btree_map::OccupiedEntry<'static, i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])>::insert as fn(btree_map::VacantEntry<'static, i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])>, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])) -> &'static mut (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2]));
    black_box(BTreeMap::<i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])>::remove::<i64> as fn(&mut BTreeMap<i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])>, &i64) -> Option<(R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])>);
    black_box(<BTreeMap<i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])> as FromIterator<(i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2]))>>::from_iter::<Vec<(i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2]))>> as fn(Vec<(i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2]))>) -> BTreeMap<i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])>);
    black_box(VecDeque::<(i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2]))>, usize, (i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2]))) -> &'a mut (i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])));
    black_box(drop_in_place::<(R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])> as unsafe fn(*mut (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2])));
    black_box(drop_in_place::<(i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2]))> as unsafe fn(*mut (i64, (R<((((((((((([u8; 20],),),),),),),),),),),), u64>, [u64; 2]))));
    black_box(<btree_map::IntoIter<((((((((((([u8; 20],),),),),),),),),),),), u64> as Iterator>::next as fn(&mut btree_map::IntoIter<((((((((((([u8; 20],),),),),),),),),),),), u64>) -> Option<(((((((((((([u8; 20],),),),),),),),),),),), u64)>);
}

/// NonZeroU64 / (R<[u8; 20], u64>, [u64; 2]): ins,iee,ve,rm,coll,vdm,dv,dkv,next
#[inline(never)]
pub fn c7_0() {
    black_box(BTreeMap::<NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])>::insert as fn(&mut BTreeMap<NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])>, NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])) -> Option<(R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])>::insert_entry as fn(btree_map::VacantEntry<'static, NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])>, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])) -> btree_map::OccupiedEntry<'static, NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])>);
    black_box(btree_map::VacantEntry::<'static, NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])>::insert as fn(btree_map::VacantEntry<'static, NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])>, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])) -> &'static mut (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2]));
    black_box(BTreeMap::<NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])>::remove::<NonZeroU64> as fn(&mut BTreeMap<NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])>, &NonZeroU64) -> Option<(R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])>);
    black_box(<BTreeMap<NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])> as FromIterator<(NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2]))>>::from_iter::<Vec<(NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2]))>> as fn(Vec<(NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2]))>) -> BTreeMap<NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])>);
    black_box(VecDeque::<(NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2]))>::insert_mut as for<'a> fn(&'a mut VecDeque<(NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2]))>, usize, (NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2]))) -> &'a mut (NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])));
    black_box(drop_in_place::<(R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])> as unsafe fn(*mut (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2])));
    black_box(drop_in_place::<(NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2]))> as unsafe fn(*mut (NonZeroU64, (R<(((((((((((([u8; 20],),),),),),),),),),),),), u64>, [u64; 2]))));
    black_box(<btree_map::IntoIter<(((((((((((([u8; 20],),),),),),),),),),),),), u64> as Iterator>::next as fn(&mut btree_map::IntoIter<(((((((((((([u8; 20],),),),),),),),),),),),), u64>) -> Option<((((((((((((([u8; 20],),),),),),),),),),),),), u64)>);
}

/// u64 / R<[u8; 20], u64>: ins,iee,rm,coll,vdm,dv,dkv,next
#[inline(never)]
pub fn c8_0() {
    black_box(BTreeMap::<u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>>::insert as fn(&mut BTreeMap<u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>>, u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>) -> Option<R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>>);
    black_box(btree_map::VacantEntry::<'static, u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>>::insert_entry as fn(btree_map::VacantEntry<'static, u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>>, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>) -> btree_map::OccupiedEntry<'static, u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>>);
    black_box(BTreeMap::<u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>>::remove::<u64> as fn(&mut BTreeMap<u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>>, &u64) -> Option<R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>>);
    black_box(<BTreeMap<u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>> as FromIterator<(u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>)>>::from_iter::<Vec<(u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>)>> as fn(Vec<(u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>)>) -> BTreeMap<u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>>);
    black_box(VecDeque::<(u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>)>, usize, (u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>)) -> &'a mut (u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>));
    black_box(drop_in_place::<R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>> as unsafe fn(*mut R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>));
    black_box(drop_in_place::<(u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>)> as unsafe fn(*mut (u64, R<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>)));
    black_box(<btree_map::IntoIter<((((((((((((([u8; 20],),),),),),),),),),),),),), u64> as Iterator>::next as fn(&mut btree_map::IntoIter<((((((((((((([u8; 20],),),),),),),),),),),),),), u64>) -> Option<(((((((((((((([u8; 20],),),),),),),),),),),),),), u64)>);
}

#[inline(never)]
pub fn run_all(_n: usize) {
    c0_0();
    c1_0();
    c2_0();
    c3_0();
    c4_0();
    c4_1();
    c4_2();
    c4_3();
    c4_4();
    c5_0();
    c6_0();
    c7_0();
    c8_0();
}
