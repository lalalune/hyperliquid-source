#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! reviewer probe for rsc4 l1glue: K -> Result<VecDeque<([u8; 20], [u64; 8])>, BTreeMap<[u8; 20], [u64; 8]>>
//! (88-byte inner element, the layout #115's 155-B glue 0x452dce0 deallocates), same fn-pointer context
//! recipe as rsc4_l1glue_f. No harness closure or comparator enters a std generic argument.
use core::hint::black_box;
use core::ptr::drop_in_place;
use std::collections::{btree_map, BTreeMap, VecDeque};
#[allow(unused_imports)]
use std::num::{NonZeroI64, NonZeroU64};
pub type R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;

/// u64 / R<[u8; 20], [u64; 8]>
#[inline(never)]
pub fn c0() {
    black_box(BTreeMap::<u64, R<[u8; 20], [u64; 8]>>::insert as fn(&mut BTreeMap<u64, R<[u8; 20], [u64; 8]>>, u64, R<[u8; 20], [u64; 8]>) -> Option<R<[u8; 20], [u64; 8]>>);
    black_box(btree_map::VacantEntry::<'static, u64, R<[u8; 20], [u64; 8]>>::insert_entry as fn(btree_map::VacantEntry<'static, u64, R<[u8; 20], [u64; 8]>>, R<[u8; 20], [u64; 8]>) -> btree_map::OccupiedEntry<'static, u64, R<[u8; 20], [u64; 8]>>);
    black_box(BTreeMap::<u64, R<[u8; 20], [u64; 8]>>::remove::<u64> as fn(&mut BTreeMap<u64, R<[u8; 20], [u64; 8]>>, &u64) -> Option<R<[u8; 20], [u64; 8]>>);
    black_box(<BTreeMap<u64, R<[u8; 20], [u64; 8]>> as FromIterator<(u64, R<[u8; 20], [u64; 8]>)>>::from_iter::<Vec<(u64, R<[u8; 20], [u64; 8]>)>> as fn(Vec<(u64, R<[u8; 20], [u64; 8]>)>) -> BTreeMap<u64, R<[u8; 20], [u64; 8]>>);
    black_box(VecDeque::<(u64, R<[u8; 20], [u64; 8]>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, R<[u8; 20], [u64; 8]>)>, usize, (u64, R<[u8; 20], [u64; 8]>)) -> &'a mut (u64, R<[u8; 20], [u64; 8]>));
    black_box(VecDeque::<(u64, R<[u8; 20], [u64; 8]>)>::insert as fn(&mut VecDeque<(u64, R<[u8; 20], [u64; 8]>)>, usize, (u64, R<[u8; 20], [u64; 8]>)));
    black_box(drop_in_place::<R<[u8; 20], [u64; 8]>> as unsafe fn(*mut R<[u8; 20], [u64; 8]>));
    black_box(drop_in_place::<(u64, R<[u8; 20], [u64; 8]>)> as unsafe fn(*mut (u64, R<[u8; 20], [u64; 8]>)));
    black_box(<btree_map::IntoIter<[u8; 20], [u64; 8]> as Iterator>::next as fn(&mut btree_map::IntoIter<[u8; 20], [u64; 8]>) -> Option<([u8; 20], [u64; 8])>);
}

/// i64 / R<[u8; 20], [u64; 8]>
#[inline(never)]
pub fn c1() {
    black_box(BTreeMap::<i64, R<([u8; 20],), [u64; 8]>>::insert as fn(&mut BTreeMap<i64, R<([u8; 20],), [u64; 8]>>, i64, R<([u8; 20],), [u64; 8]>) -> Option<R<([u8; 20],), [u64; 8]>>);
    black_box(btree_map::VacantEntry::<'static, i64, R<([u8; 20],), [u64; 8]>>::insert_entry as fn(btree_map::VacantEntry<'static, i64, R<([u8; 20],), [u64; 8]>>, R<([u8; 20],), [u64; 8]>) -> btree_map::OccupiedEntry<'static, i64, R<([u8; 20],), [u64; 8]>>);
    black_box(BTreeMap::<i64, R<([u8; 20],), [u64; 8]>>::remove::<i64> as fn(&mut BTreeMap<i64, R<([u8; 20],), [u64; 8]>>, &i64) -> Option<R<([u8; 20],), [u64; 8]>>);
    black_box(<BTreeMap<i64, R<([u8; 20],), [u64; 8]>> as FromIterator<(i64, R<([u8; 20],), [u64; 8]>)>>::from_iter::<Vec<(i64, R<([u8; 20],), [u64; 8]>)>> as fn(Vec<(i64, R<([u8; 20],), [u64; 8]>)>) -> BTreeMap<i64, R<([u8; 20],), [u64; 8]>>);
    black_box(VecDeque::<(i64, R<([u8; 20],), [u64; 8]>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, R<([u8; 20],), [u64; 8]>)>, usize, (i64, R<([u8; 20],), [u64; 8]>)) -> &'a mut (i64, R<([u8; 20],), [u64; 8]>));
    black_box(VecDeque::<(i64, R<([u8; 20],), [u64; 8]>)>::insert as fn(&mut VecDeque<(i64, R<([u8; 20],), [u64; 8]>)>, usize, (i64, R<([u8; 20],), [u64; 8]>)));
    black_box(drop_in_place::<R<([u8; 20],), [u64; 8]>> as unsafe fn(*mut R<([u8; 20],), [u64; 8]>));
    black_box(drop_in_place::<(i64, R<([u8; 20],), [u64; 8]>)> as unsafe fn(*mut (i64, R<([u8; 20],), [u64; 8]>)));
    black_box(<btree_map::IntoIter<([u8; 20],), [u64; 8]> as Iterator>::next as fn(&mut btree_map::IntoIter<([u8; 20],), [u64; 8]>) -> Option<(([u8; 20],), [u64; 8])>);
}

/// NonZeroU64 / R<[u8; 20], [u64; 8]>
#[inline(never)]
pub fn c2() {
    black_box(BTreeMap::<NonZeroU64, R<(([u8; 20],),), [u64; 8]>>::insert as fn(&mut BTreeMap<NonZeroU64, R<(([u8; 20],),), [u64; 8]>>, NonZeroU64, R<(([u8; 20],),), [u64; 8]>) -> Option<R<(([u8; 20],),), [u64; 8]>>);
    black_box(btree_map::VacantEntry::<'static, NonZeroU64, R<(([u8; 20],),), [u64; 8]>>::insert_entry as fn(btree_map::VacantEntry<'static, NonZeroU64, R<(([u8; 20],),), [u64; 8]>>, R<(([u8; 20],),), [u64; 8]>) -> btree_map::OccupiedEntry<'static, NonZeroU64, R<(([u8; 20],),), [u64; 8]>>);
    black_box(BTreeMap::<NonZeroU64, R<(([u8; 20],),), [u64; 8]>>::remove::<NonZeroU64> as fn(&mut BTreeMap<NonZeroU64, R<(([u8; 20],),), [u64; 8]>>, &NonZeroU64) -> Option<R<(([u8; 20],),), [u64; 8]>>);
    black_box(<BTreeMap<NonZeroU64, R<(([u8; 20],),), [u64; 8]>> as FromIterator<(NonZeroU64, R<(([u8; 20],),), [u64; 8]>)>>::from_iter::<Vec<(NonZeroU64, R<(([u8; 20],),), [u64; 8]>)>> as fn(Vec<(NonZeroU64, R<(([u8; 20],),), [u64; 8]>)>) -> BTreeMap<NonZeroU64, R<(([u8; 20],),), [u64; 8]>>);
    black_box(VecDeque::<(NonZeroU64, R<(([u8; 20],),), [u64; 8]>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(NonZeroU64, R<(([u8; 20],),), [u64; 8]>)>, usize, (NonZeroU64, R<(([u8; 20],),), [u64; 8]>)) -> &'a mut (NonZeroU64, R<(([u8; 20],),), [u64; 8]>));
    black_box(VecDeque::<(NonZeroU64, R<(([u8; 20],),), [u64; 8]>)>::insert as fn(&mut VecDeque<(NonZeroU64, R<(([u8; 20],),), [u64; 8]>)>, usize, (NonZeroU64, R<(([u8; 20],),), [u64; 8]>)));
    black_box(drop_in_place::<R<(([u8; 20],),), [u64; 8]>> as unsafe fn(*mut R<(([u8; 20],),), [u64; 8]>));
    black_box(drop_in_place::<(NonZeroU64, R<(([u8; 20],),), [u64; 8]>)> as unsafe fn(*mut (NonZeroU64, R<(([u8; 20],),), [u64; 8]>)));
    black_box(<btree_map::IntoIter<(([u8; 20],),), [u64; 8]> as Iterator>::next as fn(&mut btree_map::IntoIter<(([u8; 20],),), [u64; 8]>) -> Option<((([u8; 20],),), [u64; 8])>);
}

/// NonZeroI64 / R<[u8; 20], [u64; 8]>
#[inline(never)]
pub fn c3() {
    black_box(BTreeMap::<NonZeroI64, R<((([u8; 20],),),), [u64; 8]>>::insert as fn(&mut BTreeMap<NonZeroI64, R<((([u8; 20],),),), [u64; 8]>>, NonZeroI64, R<((([u8; 20],),),), [u64; 8]>) -> Option<R<((([u8; 20],),),), [u64; 8]>>);
    black_box(btree_map::VacantEntry::<'static, NonZeroI64, R<((([u8; 20],),),), [u64; 8]>>::insert_entry as fn(btree_map::VacantEntry<'static, NonZeroI64, R<((([u8; 20],),),), [u64; 8]>>, R<((([u8; 20],),),), [u64; 8]>) -> btree_map::OccupiedEntry<'static, NonZeroI64, R<((([u8; 20],),),), [u64; 8]>>);
    black_box(BTreeMap::<NonZeroI64, R<((([u8; 20],),),), [u64; 8]>>::remove::<NonZeroI64> as fn(&mut BTreeMap<NonZeroI64, R<((([u8; 20],),),), [u64; 8]>>, &NonZeroI64) -> Option<R<((([u8; 20],),),), [u64; 8]>>);
    black_box(<BTreeMap<NonZeroI64, R<((([u8; 20],),),), [u64; 8]>> as FromIterator<(NonZeroI64, R<((([u8; 20],),),), [u64; 8]>)>>::from_iter::<Vec<(NonZeroI64, R<((([u8; 20],),),), [u64; 8]>)>> as fn(Vec<(NonZeroI64, R<((([u8; 20],),),), [u64; 8]>)>) -> BTreeMap<NonZeroI64, R<((([u8; 20],),),), [u64; 8]>>);
    black_box(VecDeque::<(NonZeroI64, R<((([u8; 20],),),), [u64; 8]>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(NonZeroI64, R<((([u8; 20],),),), [u64; 8]>)>, usize, (NonZeroI64, R<((([u8; 20],),),), [u64; 8]>)) -> &'a mut (NonZeroI64, R<((([u8; 20],),),), [u64; 8]>));
    black_box(VecDeque::<(NonZeroI64, R<((([u8; 20],),),), [u64; 8]>)>::insert as fn(&mut VecDeque<(NonZeroI64, R<((([u8; 20],),),), [u64; 8]>)>, usize, (NonZeroI64, R<((([u8; 20],),),), [u64; 8]>)));
    black_box(drop_in_place::<R<((([u8; 20],),),), [u64; 8]>> as unsafe fn(*mut R<((([u8; 20],),),), [u64; 8]>));
    black_box(drop_in_place::<(NonZeroI64, R<((([u8; 20],),),), [u64; 8]>)> as unsafe fn(*mut (NonZeroI64, R<((([u8; 20],),),), [u64; 8]>)));
    black_box(<btree_map::IntoIter<((([u8; 20],),),), [u64; 8]> as Iterator>::next as fn(&mut btree_map::IntoIter<((([u8; 20],),),), [u64; 8]>) -> Option<(((([u8; 20],),),), [u64; 8])>);
}

#[inline(never)]
pub fn run_all(_n: usize) {
    c0();
    c1();
    c2();
    c3();
}
