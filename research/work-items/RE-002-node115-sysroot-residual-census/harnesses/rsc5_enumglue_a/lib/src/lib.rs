#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, clippy::type_complexity)]
//! enumglue round 5 (a): BTreeMap<u64, ([u64; 2], (Result<VecDeque<([u8; 20], [u64; 2])>, BTreeMap<[u8; 20], [u64; 2]>>, BTreeMap<u64, [u8; 12]>))> insert/remove/from_iter and VecDeque insert, with the inner [u8; 20] map drop address-taken (kept out of line, dying_next inlined into it) and the u64 map IntoIter::next address-taken (shared dying_next), the context of #115 glue 0x1c5f0d0; default CGU
use core::hint::black_box;
use core::ptr::drop_in_place;
use std::collections::{btree_map, BTreeMap, VecDeque};
pub type R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;


/// 
#[inline(never)]
pub fn a0() {
    black_box(BTreeMap::<u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))>::insert as fn(&mut BTreeMap<u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))>, u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))) -> Option<([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))>);
    black_box(btree_map::VacantEntry::<'static, u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))>::insert_entry as fn(btree_map::VacantEntry<'static, u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))>, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))) -> btree_map::OccupiedEntry<'static, u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))>);
    black_box(btree_map::VacantEntry::<'static, u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))>::insert as fn(btree_map::VacantEntry<'static, u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))>, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))) -> &'static mut ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>)));
    black_box(BTreeMap::<u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))>::remove::<u64> as fn(&mut BTreeMap<u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))>, &u64) -> Option<([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))>);
    black_box(<BTreeMap<u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))> as FromIterator<(u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>)))>>::from_iter::<Vec<(u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>)))>> as fn(Vec<(u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>)))>) -> BTreeMap<u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))>);
    black_box(VecDeque::<(u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>)))>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>)))>, usize, (u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>)))) -> &'a mut (u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))));
    black_box(VecDeque::<(u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>)))>::insert as fn(&mut VecDeque<(u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>)))>, usize, (u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>)))));
    black_box(drop_in_place::<([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))> as unsafe fn(*mut ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>))));
    black_box(drop_in_place::<(u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>)))> as unsafe fn(*mut (u64, ([u64; 2], (R<((([u8; 20],),),), [u64; 2]>, BTreeMap<(((u64,),),), [u8; 12]>)))));
    black_box(<btree_map::IntoIter<(((u64,),),), [u8; 12]> as Iterator>::next as fn(&mut btree_map::IntoIter<(((u64,),),), [u8; 12]>) -> Option<((((u64,),),), [u8; 12])>);
    black_box(drop_in_place::<BTreeMap<((([u8; 20],),),), [u64; 2]>> as unsafe fn(*mut BTreeMap<((([u8; 20],),),), [u64; 2]>));
}

pub fn run_all(_n: usize) {
    a0();
}
