#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, clippy::type_complexity)]
//! enumglue round 5 (g): BTreeMap<K, BTreeSet<E>> with K in [u8; 20], u64, i64, Option<Option<Option<bool>>> and E in u64, [u8; 20] (inner element spelled as nested 1-tuples so each context owns its set): from_iter, insert, VacantEntry::insert_entry, remove, VecDeque::insert_mut, (K, V) and V drops and btree_set IntoIter::next through fn pointers (rsc4_l1glue_k c23 recipe); default CGU
use core::hint::black_box;
use core::ptr::drop_in_place;
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::num::{NonZeroI64, NonZeroU64, NonZeroU32, NonZeroI32};
pub type R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;
use std::collections::BTreeSet;

/// [u8; 20] / BTreeSet<(u64,)>: coll,ins,iee,rm,vdm,dkv,dv,snext
#[inline(never)]
pub fn g0() {
    black_box(<BTreeMap<[u8; 20], BTreeSet<(u64,)>> as FromIterator<([u8; 20], BTreeSet<(u64,)>)>>::from_iter::<Vec<([u8; 20], BTreeSet<(u64,)>)>> as fn(Vec<([u8; 20], BTreeSet<(u64,)>)>) -> BTreeMap<[u8; 20], BTreeSet<(u64,)>>);
    black_box(BTreeMap::<[u8; 20], BTreeSet<(u64,)>>::insert as fn(&mut BTreeMap<[u8; 20], BTreeSet<(u64,)>>, [u8; 20], BTreeSet<(u64,)>) -> Option<BTreeSet<(u64,)>>);
    black_box(btree_map::VacantEntry::<'static, [u8; 20], BTreeSet<(u64,)>>::insert_entry as fn(btree_map::VacantEntry<'static, [u8; 20], BTreeSet<(u64,)>>, BTreeSet<(u64,)>) -> btree_map::OccupiedEntry<'static, [u8; 20], BTreeSet<(u64,)>>);
    black_box(BTreeMap::<[u8; 20], BTreeSet<(u64,)>>::remove::<[u8; 20]> as fn(&mut BTreeMap<[u8; 20], BTreeSet<(u64,)>>, &[u8; 20]) -> Option<BTreeSet<(u64,)>>);
    black_box(VecDeque::<([u8; 20], BTreeSet<(u64,)>)>::insert_mut as for<'a> fn(&'a mut VecDeque<([u8; 20], BTreeSet<(u64,)>)>, usize, ([u8; 20], BTreeSet<(u64,)>)) -> &'a mut ([u8; 20], BTreeSet<(u64,)>));
    black_box(drop_in_place::<([u8; 20], BTreeSet<(u64,)>)> as unsafe fn(*mut ([u8; 20], BTreeSet<(u64,)>)));
    black_box(drop_in_place::<BTreeSet<(u64,)>> as unsafe fn(*mut BTreeSet<(u64,)>));
    black_box(<std::collections::btree_set::IntoIter<(u64,)> as Iterator>::next as fn(&mut std::collections::btree_set::IntoIter<(u64,)>) -> Option<(u64,)>);
}

/// [u8; 20] / BTreeSet<(([u8; 20],),)>: coll,ins,iee,rm,vdm,dkv,dv,snext
#[inline(never)]
pub fn g1() {
    black_box(<BTreeMap<[u8; 20], BTreeSet<(([u8; 20],),)>> as FromIterator<([u8; 20], BTreeSet<(([u8; 20],),)>)>>::from_iter::<Vec<([u8; 20], BTreeSet<(([u8; 20],),)>)>> as fn(Vec<([u8; 20], BTreeSet<(([u8; 20],),)>)>) -> BTreeMap<[u8; 20], BTreeSet<(([u8; 20],),)>>);
    black_box(BTreeMap::<[u8; 20], BTreeSet<(([u8; 20],),)>>::insert as fn(&mut BTreeMap<[u8; 20], BTreeSet<(([u8; 20],),)>>, [u8; 20], BTreeSet<(([u8; 20],),)>) -> Option<BTreeSet<(([u8; 20],),)>>);
    black_box(btree_map::VacantEntry::<'static, [u8; 20], BTreeSet<(([u8; 20],),)>>::insert_entry as fn(btree_map::VacantEntry<'static, [u8; 20], BTreeSet<(([u8; 20],),)>>, BTreeSet<(([u8; 20],),)>) -> btree_map::OccupiedEntry<'static, [u8; 20], BTreeSet<(([u8; 20],),)>>);
    black_box(BTreeMap::<[u8; 20], BTreeSet<(([u8; 20],),)>>::remove::<[u8; 20]> as fn(&mut BTreeMap<[u8; 20], BTreeSet<(([u8; 20],),)>>, &[u8; 20]) -> Option<BTreeSet<(([u8; 20],),)>>);
    black_box(VecDeque::<([u8; 20], BTreeSet<(([u8; 20],),)>)>::insert_mut as for<'a> fn(&'a mut VecDeque<([u8; 20], BTreeSet<(([u8; 20],),)>)>, usize, ([u8; 20], BTreeSet<(([u8; 20],),)>)) -> &'a mut ([u8; 20], BTreeSet<(([u8; 20],),)>));
    black_box(drop_in_place::<([u8; 20], BTreeSet<(([u8; 20],),)>)> as unsafe fn(*mut ([u8; 20], BTreeSet<(([u8; 20],),)>)));
    black_box(drop_in_place::<BTreeSet<(([u8; 20],),)>> as unsafe fn(*mut BTreeSet<(([u8; 20],),)>));
    black_box(<std::collections::btree_set::IntoIter<(([u8; 20],),)> as Iterator>::next as fn(&mut std::collections::btree_set::IntoIter<(([u8; 20],),)>) -> Option<(([u8; 20],),)>);
}

/// u64 / BTreeSet<(((u64,),),)>: coll,ins,iee,rm,vdm,dkv,dv,snext
#[inline(never)]
pub fn g2() {
    black_box(<BTreeMap<u64, BTreeSet<(((u64,),),)>> as FromIterator<(u64, BTreeSet<(((u64,),),)>)>>::from_iter::<Vec<(u64, BTreeSet<(((u64,),),)>)>> as fn(Vec<(u64, BTreeSet<(((u64,),),)>)>) -> BTreeMap<u64, BTreeSet<(((u64,),),)>>);
    black_box(BTreeMap::<u64, BTreeSet<(((u64,),),)>>::insert as fn(&mut BTreeMap<u64, BTreeSet<(((u64,),),)>>, u64, BTreeSet<(((u64,),),)>) -> Option<BTreeSet<(((u64,),),)>>);
    black_box(btree_map::VacantEntry::<'static, u64, BTreeSet<(((u64,),),)>>::insert_entry as fn(btree_map::VacantEntry<'static, u64, BTreeSet<(((u64,),),)>>, BTreeSet<(((u64,),),)>) -> btree_map::OccupiedEntry<'static, u64, BTreeSet<(((u64,),),)>>);
    black_box(BTreeMap::<u64, BTreeSet<(((u64,),),)>>::remove::<u64> as fn(&mut BTreeMap<u64, BTreeSet<(((u64,),),)>>, &u64) -> Option<BTreeSet<(((u64,),),)>>);
    black_box(VecDeque::<(u64, BTreeSet<(((u64,),),)>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, BTreeSet<(((u64,),),)>)>, usize, (u64, BTreeSet<(((u64,),),)>)) -> &'a mut (u64, BTreeSet<(((u64,),),)>));
    black_box(drop_in_place::<(u64, BTreeSet<(((u64,),),)>)> as unsafe fn(*mut (u64, BTreeSet<(((u64,),),)>)));
    black_box(drop_in_place::<BTreeSet<(((u64,),),)>> as unsafe fn(*mut BTreeSet<(((u64,),),)>));
    black_box(<std::collections::btree_set::IntoIter<(((u64,),),)> as Iterator>::next as fn(&mut std::collections::btree_set::IntoIter<(((u64,),),)>) -> Option<(((u64,),),)>);
}

/// u64 / BTreeSet<(((([u8; 20],),),),)>: coll,ins,iee,rm,vdm,dkv,dv,snext
#[inline(never)]
pub fn g3() {
    black_box(<BTreeMap<u64, BTreeSet<(((([u8; 20],),),),)>> as FromIterator<(u64, BTreeSet<(((([u8; 20],),),),)>)>>::from_iter::<Vec<(u64, BTreeSet<(((([u8; 20],),),),)>)>> as fn(Vec<(u64, BTreeSet<(((([u8; 20],),),),)>)>) -> BTreeMap<u64, BTreeSet<(((([u8; 20],),),),)>>);
    black_box(BTreeMap::<u64, BTreeSet<(((([u8; 20],),),),)>>::insert as fn(&mut BTreeMap<u64, BTreeSet<(((([u8; 20],),),),)>>, u64, BTreeSet<(((([u8; 20],),),),)>) -> Option<BTreeSet<(((([u8; 20],),),),)>>);
    black_box(btree_map::VacantEntry::<'static, u64, BTreeSet<(((([u8; 20],),),),)>>::insert_entry as fn(btree_map::VacantEntry<'static, u64, BTreeSet<(((([u8; 20],),),),)>>, BTreeSet<(((([u8; 20],),),),)>) -> btree_map::OccupiedEntry<'static, u64, BTreeSet<(((([u8; 20],),),),)>>);
    black_box(BTreeMap::<u64, BTreeSet<(((([u8; 20],),),),)>>::remove::<u64> as fn(&mut BTreeMap<u64, BTreeSet<(((([u8; 20],),),),)>>, &u64) -> Option<BTreeSet<(((([u8; 20],),),),)>>);
    black_box(VecDeque::<(u64, BTreeSet<(((([u8; 20],),),),)>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, BTreeSet<(((([u8; 20],),),),)>)>, usize, (u64, BTreeSet<(((([u8; 20],),),),)>)) -> &'a mut (u64, BTreeSet<(((([u8; 20],),),),)>));
    black_box(drop_in_place::<(u64, BTreeSet<(((([u8; 20],),),),)>)> as unsafe fn(*mut (u64, BTreeSet<(((([u8; 20],),),),)>)));
    black_box(drop_in_place::<BTreeSet<(((([u8; 20],),),),)>> as unsafe fn(*mut BTreeSet<(((([u8; 20],),),),)>));
    black_box(<std::collections::btree_set::IntoIter<(((([u8; 20],),),),)> as Iterator>::next as fn(&mut std::collections::btree_set::IntoIter<(((([u8; 20],),),),)>) -> Option<(((([u8; 20],),),),)>);
}

/// i64 / BTreeSet<(((((u64,),),),),)>: coll,ins,iee,rm,vdm,dkv,dv,snext
#[inline(never)]
pub fn g4() {
    black_box(<BTreeMap<i64, BTreeSet<(((((u64,),),),),)>> as FromIterator<(i64, BTreeSet<(((((u64,),),),),)>)>>::from_iter::<Vec<(i64, BTreeSet<(((((u64,),),),),)>)>> as fn(Vec<(i64, BTreeSet<(((((u64,),),),),)>)>) -> BTreeMap<i64, BTreeSet<(((((u64,),),),),)>>);
    black_box(BTreeMap::<i64, BTreeSet<(((((u64,),),),),)>>::insert as fn(&mut BTreeMap<i64, BTreeSet<(((((u64,),),),),)>>, i64, BTreeSet<(((((u64,),),),),)>) -> Option<BTreeSet<(((((u64,),),),),)>>);
    black_box(btree_map::VacantEntry::<'static, i64, BTreeSet<(((((u64,),),),),)>>::insert_entry as fn(btree_map::VacantEntry<'static, i64, BTreeSet<(((((u64,),),),),)>>, BTreeSet<(((((u64,),),),),)>) -> btree_map::OccupiedEntry<'static, i64, BTreeSet<(((((u64,),),),),)>>);
    black_box(BTreeMap::<i64, BTreeSet<(((((u64,),),),),)>>::remove::<i64> as fn(&mut BTreeMap<i64, BTreeSet<(((((u64,),),),),)>>, &i64) -> Option<BTreeSet<(((((u64,),),),),)>>);
    black_box(VecDeque::<(i64, BTreeSet<(((((u64,),),),),)>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, BTreeSet<(((((u64,),),),),)>)>, usize, (i64, BTreeSet<(((((u64,),),),),)>)) -> &'a mut (i64, BTreeSet<(((((u64,),),),),)>));
    black_box(drop_in_place::<(i64, BTreeSet<(((((u64,),),),),)>)> as unsafe fn(*mut (i64, BTreeSet<(((((u64,),),),),)>)));
    black_box(drop_in_place::<BTreeSet<(((((u64,),),),),)>> as unsafe fn(*mut BTreeSet<(((((u64,),),),),)>));
    black_box(<std::collections::btree_set::IntoIter<(((((u64,),),),),)> as Iterator>::next as fn(&mut std::collections::btree_set::IntoIter<(((((u64,),),),),)>) -> Option<(((((u64,),),),),)>);
}

/// i64 / BTreeSet<(((((([u8; 20],),),),),),)>: coll,ins,iee,rm,vdm,dkv,dv,snext
#[inline(never)]
pub fn g5() {
    black_box(<BTreeMap<i64, BTreeSet<(((((([u8; 20],),),),),),)>> as FromIterator<(i64, BTreeSet<(((((([u8; 20],),),),),),)>)>>::from_iter::<Vec<(i64, BTreeSet<(((((([u8; 20],),),),),),)>)>> as fn(Vec<(i64, BTreeSet<(((((([u8; 20],),),),),),)>)>) -> BTreeMap<i64, BTreeSet<(((((([u8; 20],),),),),),)>>);
    black_box(BTreeMap::<i64, BTreeSet<(((((([u8; 20],),),),),),)>>::insert as fn(&mut BTreeMap<i64, BTreeSet<(((((([u8; 20],),),),),),)>>, i64, BTreeSet<(((((([u8; 20],),),),),),)>) -> Option<BTreeSet<(((((([u8; 20],),),),),),)>>);
    black_box(btree_map::VacantEntry::<'static, i64, BTreeSet<(((((([u8; 20],),),),),),)>>::insert_entry as fn(btree_map::VacantEntry<'static, i64, BTreeSet<(((((([u8; 20],),),),),),)>>, BTreeSet<(((((([u8; 20],),),),),),)>) -> btree_map::OccupiedEntry<'static, i64, BTreeSet<(((((([u8; 20],),),),),),)>>);
    black_box(BTreeMap::<i64, BTreeSet<(((((([u8; 20],),),),),),)>>::remove::<i64> as fn(&mut BTreeMap<i64, BTreeSet<(((((([u8; 20],),),),),),)>>, &i64) -> Option<BTreeSet<(((((([u8; 20],),),),),),)>>);
    black_box(VecDeque::<(i64, BTreeSet<(((((([u8; 20],),),),),),)>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, BTreeSet<(((((([u8; 20],),),),),),)>)>, usize, (i64, BTreeSet<(((((([u8; 20],),),),),),)>)) -> &'a mut (i64, BTreeSet<(((((([u8; 20],),),),),),)>));
    black_box(drop_in_place::<(i64, BTreeSet<(((((([u8; 20],),),),),),)>)> as unsafe fn(*mut (i64, BTreeSet<(((((([u8; 20],),),),),),)>)));
    black_box(drop_in_place::<BTreeSet<(((((([u8; 20],),),),),),)>> as unsafe fn(*mut BTreeSet<(((((([u8; 20],),),),),),)>));
    black_box(<std::collections::btree_set::IntoIter<(((((([u8; 20],),),),),),)> as Iterator>::next as fn(&mut std::collections::btree_set::IntoIter<(((((([u8; 20],),),),),),)>) -> Option<(((((([u8; 20],),),),),),)>);
}

/// Option<Option<Option<bool>>> / BTreeSet<(((((((u64,),),),),),),)>: coll,ins,iee,rm,vdm,dkv,dv,snext
#[inline(never)]
pub fn g6() {
    black_box(<BTreeMap<Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>> as FromIterator<(Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>)>>::from_iter::<Vec<(Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>)>> as fn(Vec<(Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>)>) -> BTreeMap<Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>>);
    black_box(BTreeMap::<Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>>::insert as fn(&mut BTreeMap<Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>>, Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>) -> Option<BTreeSet<(((((((u64,),),),),),),)>>);
    black_box(btree_map::VacantEntry::<'static, Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>>::insert_entry as fn(btree_map::VacantEntry<'static, Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>>, BTreeSet<(((((((u64,),),),),),),)>) -> btree_map::OccupiedEntry<'static, Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>>);
    black_box(BTreeMap::<Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>>::remove::<Option<Option<Option<bool>>>> as fn(&mut BTreeMap<Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>>, &Option<Option<Option<bool>>>) -> Option<BTreeSet<(((((((u64,),),),),),),)>>);
    black_box(VecDeque::<(Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>)>, usize, (Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>)) -> &'a mut (Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>));
    black_box(drop_in_place::<(Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>)> as unsafe fn(*mut (Option<Option<Option<bool>>>, BTreeSet<(((((((u64,),),),),),),)>)));
    black_box(drop_in_place::<BTreeSet<(((((((u64,),),),),),),)>> as unsafe fn(*mut BTreeSet<(((((((u64,),),),),),),)>));
    black_box(<std::collections::btree_set::IntoIter<(((((((u64,),),),),),),)> as Iterator>::next as fn(&mut std::collections::btree_set::IntoIter<(((((((u64,),),),),),),)>) -> Option<(((((((u64,),),),),),),)>);
}

/// Option<Option<Option<bool>>> / BTreeSet<(((((((([u8; 20],),),),),),),),)>: coll,ins,iee,rm,vdm,dkv,dv,snext
#[inline(never)]
pub fn g7() {
    black_box(<BTreeMap<Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>> as FromIterator<(Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>)>>::from_iter::<Vec<(Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>)>> as fn(Vec<(Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>)>) -> BTreeMap<Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>>);
    black_box(BTreeMap::<Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>>::insert as fn(&mut BTreeMap<Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>>, Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>) -> Option<BTreeSet<(((((((([u8; 20],),),),),),),),)>>);
    black_box(btree_map::VacantEntry::<'static, Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>>::insert_entry as fn(btree_map::VacantEntry<'static, Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>) -> btree_map::OccupiedEntry<'static, Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>>);
    black_box(BTreeMap::<Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>>::remove::<Option<Option<Option<bool>>>> as fn(&mut BTreeMap<Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>>, &Option<Option<Option<bool>>>) -> Option<BTreeSet<(((((((([u8; 20],),),),),),),),)>>);
    black_box(VecDeque::<(Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>)>, usize, (Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>)) -> &'a mut (Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>));
    black_box(drop_in_place::<(Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>)> as unsafe fn(*mut (Option<Option<Option<bool>>>, BTreeSet<(((((((([u8; 20],),),),),),),),)>)));
    black_box(drop_in_place::<BTreeSet<(((((((([u8; 20],),),),),),),),)>> as unsafe fn(*mut BTreeSet<(((((((([u8; 20],),),),),),),),)>));
    black_box(<std::collections::btree_set::IntoIter<(((((((([u8; 20],),),),),),),),)> as Iterator>::next as fn(&mut std::collections::btree_set::IntoIter<(((((((([u8; 20],),),),),),),),)>) -> Option<(((((((([u8; 20],),),),),),),),)>);
}

pub fn run_all(_n: usize) {
    g0();
    g1();
    g2();
    g3();
    g4();
    g5();
    g6();
    g7();
}
