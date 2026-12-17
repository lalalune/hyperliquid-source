#![forbid(unsafe_code)]
#![allow(dead_code)]
//! glue2 round 4: BTreeMap<u64, V> and VecDeque<(u64, V)> for a 200-byte V with Vec<u64> at +0x30 and Option<Vec<[u8; 32]>> at +0x58
//! behind an Option<u64> tag (residual node #115 glue 0x1c5fd10), and a 216-byte two-variant Result over V. Fn pointers only.
use core::hint::black_box;
#[allow(unused_imports)]
use std::collections::{btree_map, BTreeMap, VecDeque};

pub type V200 = (Option<u64>, ([u64; 4], (Vec<u64>, ([u64; 2], Option<Vec<[u8; 32]>>))), [u64; 11]);
pub type V216 = Result<(V200, [u64; 2]), V200>;

#[inline(never)]
pub fn run_all(_n: usize) -> usize {
    black_box(<BTreeMap<u64, V216> as FromIterator<(u64, V216)>>::from_iter::<Vec<(u64, V216)>> as fn(Vec<(u64, V216)>) -> BTreeMap<u64, V216>);
    black_box(BTreeMap::<u64, V216>::insert as fn(&mut BTreeMap<u64, V216>, u64, V216) -> Option<V216>);
    black_box(btree_map::VacantEntry::<'static, u64, V216>::insert as fn(btree_map::VacantEntry<'static, u64, V216>, V216) -> &'static mut V216);
    black_box(BTreeMap::<u64, V216>::entry as fn(&'static mut BTreeMap<u64, V216>, u64) -> btree_map::Entry<'static, u64, V216>);
    black_box(BTreeMap::<u64, V216>::remove::<u64> as fn(&mut BTreeMap<u64, V216>, &u64) -> Option<V216>);
    black_box(BTreeMap::<u64, V216>::remove_entry::<u64> as fn(&mut BTreeMap<u64, V216>, &u64) -> Option<(u64, V216)>);
    black_box(btree_map::OccupiedEntry::<'static, u64, V216>::remove_entry as fn(btree_map::OccupiedEntry<'static, u64, V216>) -> (u64, V216));
    black_box(btree_map::OccupiedEntry::<'static, u64, V216>::remove as fn(btree_map::OccupiedEntry<'static, u64, V216>) -> V216);
    black_box(BTreeMap::<u64, V216>::pop_first as fn(&mut BTreeMap<u64, V216>) -> Option<(u64, V216)>);
    black_box(VecDeque::<(u64, V216)>::insert as fn(&mut VecDeque<(u64, V216)>, usize, (u64, V216)));
    black_box(VecDeque::<(u64, V216)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, V216)>, usize, (u64, V216)) -> &'a mut (u64, V216));
    black_box(VecDeque::<(u64, V216)>::push_back as fn(&mut VecDeque<(u64, V216)>, (u64, V216)));
    black_box(core::ptr::drop_in_place::<V216> as unsafe fn(*mut V216));
    0
}
