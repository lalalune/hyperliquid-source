#![forbid(unsafe_code)]
#![allow(dead_code)]
//! btnode residual partition: BTreeMap<K, V> node-level monomorphizations (insert_recursing, VacantEntry::insert_entry,
//! remove_kv_tracking / remove_leaf_kv / fix_node_and_affected_ancestors / bulk_steal / merge_tracking_child_edge,
//! find_leaf_edges_spanning_range) over std-only key/value layouts recovered from the #115 leaf-node offsets and
//! niche compares. Every generic is instantiated through a fn pointer in one #[inline(never)] context function per
//! (K, V); the retain predicate is a fn-pointer type, never a harness closure.
use core::hint::black_box;
use std::collections::btree_map::{self, BTreeMap, Entry};
use std::num::NonZeroU64;
use std::ops::{Bound, Range, RangeFrom, RangeFull, RangeInclusive, RangeTo};

fn keep<K, V>(_: &K, _: &mut V) -> bool {
    true
}

#[inline(never)]
pub fn ins<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
}

#[inline(never)]
pub fn rm<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(BTreeMap::<K, V>::remove_entry::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_last as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove_entry as fn(btree_map::OccupiedEntry<'static, K, V>) -> (K, V));
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove as fn(btree_map::OccupiedEntry<'static, K, V>) -> V);
    black_box(BTreeMap::<K, V>::retain::<fn(&K, &mut V) -> bool> as fn(&mut BTreeMap<K, V>, fn(&K, &mut V) -> bool));
    black_box(keep::<K, V> as fn(&K, &mut V) -> bool);
}

#[inline(never)]
pub fn ops<K: Ord + 'static, V: 'static>() {
    black_box(btree_map::VacantEntry::<'static, K, V>::insert as fn(btree_map::VacantEntry<'static, K, V>, V) -> &'static mut V);
    black_box(btree_map::VacantEntry::<'static, K, V>::insert_entry as fn(btree_map::VacantEntry<'static, K, V>, V) -> btree_map::OccupiedEntry<'static, K, V>);
    black_box(Entry::<'static, K, V>::or_insert as fn(Entry<'static, K, V>, V) -> &'static mut V);
    black_box(BTreeMap::<K, V>::entry as fn(&'static mut BTreeMap<K, V>, K) -> Entry<'static, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, RangeFull> as fn(&BTreeMap<K, V>, RangeFull) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, Range<K>> as fn(&BTreeMap<K, V>, Range<K>) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, RangeInclusive<K>> as fn(&BTreeMap<K, V>, RangeInclusive<K>) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, RangeFrom<K>> as fn(&BTreeMap<K, V>, RangeFrom<K>) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, RangeTo<K>> as fn(&BTreeMap<K, V>, RangeTo<K>) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, (Bound<K>, Bound<K>)> as fn(&BTreeMap<K, V>, (Bound<K>, Bound<K>)) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range_mut::<K, Range<K>> as fn(&mut BTreeMap<K, V>, Range<K>) -> btree_map::RangeMut<'_, K, V>);
    black_box(BTreeMap::<K, V>::range_mut::<K, RangeFrom<K>> as fn(&mut BTreeMap<K, V>, RangeFrom<K>) -> btree_map::RangeMut<'_, K, V>);
    black_box(BTreeMap::<K, V>::split_off::<K> as fn(&mut BTreeMap<K, V>, &K) -> BTreeMap<K, V>);
    black_box(BTreeMap::<K, V>::append as fn(&mut BTreeMap<K, V>, &mut BTreeMap<K, V>));
    black_box(<btree_map::Range<'static, K, V> as Iterator>::next as fn(&mut btree_map::Range<'static, K, V>) -> Option<(&'static K, &'static V)>);
    black_box(<btree_map::Range<'static, K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::Range<'static, K, V>) -> Option<(&'static K, &'static V)>);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    ins::<&'static [u8], &'static str>();
    rm::<&'static [u8], &'static str>();
    ops::<&'static [u8], &'static str>();
    ins::<[u64; 4], [u64; 47]>();
    rm::<[u64; 4], [u64; 47]>();
    ops::<[u64; 4], [u64; 47]>();
    ins::<[u64; 4], [u64; 11]>();
    rm::<[u64; 4], [u64; 11]>();
    ops::<[u64; 4], [u64; 11]>();
    ins::<(bool, [u8; 7], u64), u64>();
    rm::<(bool, [u8; 7], u64), u64>();
    ops::<(bool, [u8; 7], u64), u64>();
    ins::<u32, ([u64; 3], bool, [u8; 7])>();
    rm::<u32, ([u64; 3], bool, [u8; 7])>();
    ops::<u32, ([u64; 3], bool, [u8; 7])>();
    ins::<[u8; 20], ([u32; 3], bool, [u8; 23])>();
    rm::<[u8; 20], ([u32; 3], bool, [u8; 23])>();
    ops::<[u8; 20], ([u32; 3], bool, [u8; 23])>();
    ins::<i64, (u64, bool, [u8; 79])>();
    rm::<i64, (u64, bool, [u8; 79])>();
    ops::<i64, (u64, bool, [u8; 79])>();
    ins::<i64, ([u64; 4], [u8; 2], bool, [u8; 69])>();
    rm::<i64, ([u64; 4], [u8; 2], bool, [u8; 69])>();
    ops::<i64, ([u64; 4], [u8; 2], bool, [u8; 69])>();
    ins::<[u32; 4], Option<[u64; 4]>>();
    rm::<[u32; 4], Option<[u64; 4]>>();
    ops::<[u32; 4], Option<[u64; 4]>>();
    ins::<u64, Option<[u64; 21]>>();
    rm::<u64, Option<[u64; 21]>>();
    ops::<u64, Option<[u64; 21]>>();
    ins::<(bool, [u8; 19]), u64>();
    rm::<(bool, [u8; 19]), u64>();
    ops::<(bool, [u8; 19]), u64>();
    ins::<(), [u64; 34]>();
    rm::<(), [u64; 34]>();
    ops::<(), [u64; 34]>();
    ins::<[u8; 20], ()>();
    rm::<[u8; 20], ()>();
    ops::<[u8; 20], ()>();
    ins::<u64, [u32; 3]>();
    rm::<u64, [u32; 3]>();
    ops::<u64, [u32; 3]>();
    ins::<u64, (u64, bool, [u8; 79])>();
    rm::<u64, (u64, bool, [u8; 79])>();
    ops::<u64, (u64, bool, [u8; 79])>();
    ins::<([u64; 7], Option<Option<Option<Option<bool>>>>, [u8; 7]), [u64; 5]>();
    rm::<([u64; 7], Option<Option<Option<Option<bool>>>>, [u8; 7]), [u64; 5]>();
    ops::<([u64; 7], Option<Option<Option<Option<bool>>>>, [u8; 7]), [u64; 5]>();
    ins::<char, (u64, u64)>();
    rm::<char, (u64, u64)>();
    ops::<char, (u64, u64)>();
    ins::<[u64; 7], Option<Option<u64>>>();
    rm::<[u64; 7], Option<Option<u64>>>();
    ops::<[u64; 7], Option<Option<u64>>>();
    ins::<[u8; 20], Option<Option<u64>>>();
    rm::<[u8; 20], Option<Option<u64>>>();
    ops::<[u8; 20], Option<Option<u64>>>();
    ins::<[u8; 20], ([u32; 6], bool, [u8; 3])>();
    rm::<[u8; 20], ([u32; 6], bool, [u8; 3])>();
    ops::<[u8; 20], ([u32; 6], bool, [u8; 3])>();
    ins::<[u64; 4], Option<Option<u64>>>();
    rm::<[u64; 4], Option<Option<u64>>>();
    ops::<[u64; 4], Option<Option<u64>>>();
    ins::<[u8; 20], (Option<bool>, [u8; 20])>();
    rm::<[u8; 20], (Option<bool>, [u8; 20])>();
    ops::<[u8; 20], (Option<bool>, [u8; 20])>();
    ins::<u64, Option<Option<[u64; 9]>>>();
    rm::<u64, Option<Option<[u64; 9]>>>();
    ops::<u64, Option<Option<[u64; 9]>>>();
    ins::<(Option<Option<Option<bool>>>, [u8; 20]), ()>();
    rm::<(Option<Option<Option<bool>>>, [u8; 20]), ()>();
    ops::<(Option<Option<Option<bool>>>, [u8; 20]), ()>();
    ins::<u64, Option<[u32; 15]>>();
    rm::<u64, Option<[u32; 15]>>();
    ops::<u64, Option<[u32; 15]>>();
    ins::<Option<[u64; 5]>, ()>();
    rm::<Option<[u64; 5]>, ()>();
    ops::<Option<[u64; 5]>, ()>();
    ins::<(bool, [u8; 7], u64), [u64; 4]>();
    rm::<(bool, [u8; 7], u64), [u64; 4]>();
    ops::<(bool, [u8; 7], u64), [u64; 4]>();
    ins::<(bool, [u8; 7], u64), ()>();
    rm::<(bool, [u8; 7], u64), ()>();
    ops::<(bool, [u8; 7], u64), ()>();
    ins::<(Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<bool>>>>>>>>>>>>>>>>>>>>>, [u8; 20]), ()>();
    rm::<(Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<bool>>>>>>>>>>>>>>>>>>>>>, [u8; 20]), ()>();
    ops::<(Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<bool>>>>>>>>>>>>>>>>>>>>>, [u8; 20]), ()>();
    ins::<u64, Option<[u64; 3]>>();
    rm::<u64, Option<[u64; 3]>>();
    ops::<u64, Option<[u64; 3]>>();
    ins::<([u64; 2], (u8, Option<bool>), [u8; 6]), ()>();
    rm::<([u64; 2], (u8, Option<bool>), [u8; 6]), ()>();
    ops::<([u64; 2], (u8, Option<bool>), [u8; 6]), ()>();
    ins::<u64, [u64; 8]>();
    rm::<u64, [u64; 8]>();
    ops::<u64, [u64; 8]>();
    ins::<u64, [u64; 3]>();
    rm::<u64, [u64; 3]>();
    ops::<u64, [u64; 3]>();
    ins::<u64, [u64; 4]>();
    rm::<u64, [u64; 4]>();
    ops::<u64, [u64; 4]>();
    ins::<[u8; 20], [u32; 3]>();
    rm::<[u8; 20], [u32; 3]>();
    ops::<[u8; 20], [u32; 3]>();
    ins::<[u8; 20], (u64, bool)>();
    rm::<[u8; 20], (u64, bool)>();
    ops::<[u8; 20], (u64, bool)>();
    ins::<NonZeroU64, ()>();
    rm::<NonZeroU64, ()>();
    ops::<NonZeroU64, ()>();
    ins::<([u8; 20], bool), Option<NonZeroU64>>();
    rm::<([u8; 20], bool), Option<NonZeroU64>>();
    ops::<([u8; 20], bool), Option<NonZeroU64>>();
    ins::<[u8; 20], Option<NonZeroU64>>();
    rm::<[u8; 20], Option<NonZeroU64>>();
    ops::<[u8; 20], Option<NonZeroU64>>();
    ins::<[u8; 17], u64>();
    rm::<[u8; 17], u64>();
    ops::<[u8; 17], u64>();
    ins::<Option<Option<[u64; 3]>>, ()>();
    rm::<Option<Option<[u64; 3]>>, ()>();
    ops::<Option<Option<[u64; 3]>>, ()>();
    ins::<[u8; 20], Option<[u64; 12]>>();
    rm::<[u8; 20], Option<[u64; 12]>>();
    ops::<[u8; 20], Option<[u64; 12]>>();
    ins::<[u8; 20], u32>();
    rm::<[u8; 20], u32>();
    ops::<[u8; 20], u32>();
    ins::<[u8; 20], [u64; 4]>();
    rm::<[u8; 20], [u64; 4]>();
    ops::<[u8; 20], [u64; 4]>();
    ins::<&'static [u8], Option<Option<Option<Option<Option<[u64; 6]>>>>>>();
    rm::<&'static [u8], Option<Option<Option<Option<Option<[u64; 6]>>>>>>();
    ops::<&'static [u8], Option<Option<Option<Option<Option<[u64; 6]>>>>>>();
    ins::<&'static [u8], [u64; 7]>();
    rm::<&'static [u8], [u64; 7]>();
    ops::<&'static [u8], [u64; 7]>();
    ins::<&'static str, [u64; 7]>();
    rm::<&'static str, [u64; 7]>();
    ops::<&'static str, [u64; 7]>();
}
