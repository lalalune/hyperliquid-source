#![forbid(unsafe_code)]
#![allow(dead_code)]
//! glue2 package, round 4: BTreeMap<u64, V> and VecDeque<(u64, V)> instances whose value drop glue drops a
//! Vec<u64> at +0x30 and then an Option<Vec<[u8; 32]>> at +0x58 of a 200-byte value whose first qword is a
//! two-state tag (residual node #115 glue 0x1c5fd10). The 216-byte value is a two-variant enum whose
//! niche-encoded variant (tag 2 at +0) holds the 200-byte value at +8 and whose dataful variant holds it at +0
//! followed by 16 Copy bytes. Field offsets come from rustc's niche-first ordering: a tuple keeps its last field
//! last, so ([u64; 4], Vec<u64>) puts the Vec at +0x20. Instantiated through fn pointers only.
use core::hint::black_box;
use std::collections::{btree_map, BTreeMap, VecDeque};

pub type V200 = (Option<u64>, ([u64; 4], Vec<u64>), ([u64; 2], Option<Vec<[u8; 32]>>), [u64; 11]);
pub type V216 = Result<(V200, [u64; 2]), V200>;

#[inline(never)]
pub fn maps<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
    black_box(core::ptr::drop_in_place::<btree_map::IntoIter<K, V>> as unsafe fn(*mut btree_map::IntoIter<K, V>));
    black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
    black_box(btree_map::VacantEntry::<'static, K, V>::insert as fn(btree_map::VacantEntry<'static, K, V>, V) -> &'static mut V);
    black_box(BTreeMap::<K, V>::entry as fn(&'static mut BTreeMap<K, V>, K) -> btree_map::Entry<'static, K, V>);
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove_entry as fn(btree_map::OccupiedEntry<'static, K, V>) -> (K, V));
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove as fn(btree_map::OccupiedEntry<'static, K, V>) -> V);
    black_box(<BTreeMap<K, V> as FromIterator<(K, V)>>::from_iter::<Vec<(K, V)>> as fn(Vec<(K, V)>) -> BTreeMap<K, V>);
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_last as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::append as fn(&mut BTreeMap<K, V>, &mut BTreeMap<K, V>));
    black_box(BTreeMap::<K, V>::split_off::<K> as fn(&mut BTreeMap<K, V>, &K) -> BTreeMap<K, V>);
    black_box(<BTreeMap<K, V> as Extend<(K, V)>>::extend::<Vec<(K, V)>> as fn(&mut BTreeMap<K, V>, Vec<(K, V)>));
    black_box(VecDeque::<(K, V)>::insert as fn(&mut VecDeque<(K, V)>, usize, (K, V)));
    black_box(VecDeque::<(K, V)>::push_back as fn(&mut VecDeque<(K, V)>, (K, V)));
    black_box(<VecDeque<(K, V)> as Clone>::clone as fn(&VecDeque<(K, V)>) -> VecDeque<(K, V)>);
    black_box(<Vec<(K, V)> as Clone>::clone as fn(&Vec<(K, V)>) -> Vec<(K, V)>);
    black_box(core::ptr::drop_in_place::<V> as unsafe fn(*mut V));
    black_box(<V as Clone>::clone as fn(&V) -> V);
}

#[inline(never)]
pub fn run_all(_n: usize) {
    maps::<u64, V216>();
    maps::<u64, V200>();
}
