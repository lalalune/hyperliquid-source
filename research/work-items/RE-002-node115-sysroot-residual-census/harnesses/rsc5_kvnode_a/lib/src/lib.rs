#![forbid(unsafe_code)]
#![allow(dead_code)]
#![allow(unused_imports)]
//! kvnode round 5 harness: std-only BTreeMap instantiations through fn pointers, one #[inline(never)] context per (K, V).
use core::hint::black_box;
use std::collections::btree_map::{self, BTreeMap};
use std::collections::BTreeSet;
use std::cmp::{Ordering, Reverse};
use std::num::{NonZeroU8, NonZeroU16, NonZeroU32, NonZeroU64, NonZeroI64, NonZeroUsize};
use std::ops::{Bound, Range, RangeFrom, RangeFull, RangeInclusive, RangeTo};

type P<K, V> = fn(&K, &mut V) -> bool;

#[inline(never)]
pub fn full<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(BTreeMap::<K, V>::remove_entry::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_last as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove_entry as fn(btree_map::OccupiedEntry<'static, K, V>) -> (K, V));
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove as fn(btree_map::OccupiedEntry<'static, K, V>) -> V);
    black_box(BTreeMap::<K, V>::retain::<P<K, V>> as fn(&mut BTreeMap<K, V>, P<K, V>));
}
#[inline(never)]
pub fn ie<K: Ord + 'static, V: 'static>() {
    black_box(btree_map::VacantEntry::<'static, K, V>::insert_entry as fn(btree_map::VacantEntry<'static, K, V>, V) -> btree_map::OccupiedEntry<'static, K, V>);
}
#[inline(never)]
pub fn ops<K: Ord + 'static, V: 'static>() {
    black_box(btree_map::VacantEntry::<'static, K, V>::insert as fn(btree_map::VacantEntry<'static, K, V>, V) -> &'static mut V);
    black_box(BTreeMap::<K, V>::entry as fn(&'static mut BTreeMap<K, V>, K) -> btree_map::Entry<'static, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, RangeFull> as fn(&BTreeMap<K, V>, RangeFull) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, Range<K>> as fn(&BTreeMap<K, V>, Range<K>) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, RangeInclusive<K>> as fn(&BTreeMap<K, V>, RangeInclusive<K>) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, RangeFrom<K>> as fn(&BTreeMap<K, V>, RangeFrom<K>) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, RangeTo<K>> as fn(&BTreeMap<K, V>, RangeTo<K>) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, (Bound<K>, Bound<K>)> as fn(&BTreeMap<K, V>, (Bound<K>, Bound<K>)) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range_mut::<K, Range<K>> as fn(&mut BTreeMap<K, V>, Range<K>) -> btree_map::RangeMut<'_, K, V>);
    black_box(BTreeMap::<K, V>::range_mut::<K, RangeFrom<K>> as fn(&mut BTreeMap<K, V>, RangeFrom<K>) -> btree_map::RangeMut<'_, K, V>);
}
#[inline(never)]
pub fn rem2<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(BTreeMap::<K, V>::range::<K, RangeInclusive<K>> as fn(&BTreeMap<K, V>, RangeInclusive<K>) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, RangeFrom<K>> as fn(&BTreeMap<K, V>, RangeFrom<K>) -> btree_map::Range<'_, K, V>);
}

#[inline(never)]
pub fn run_all(_n: usize) {
    ops::<[u8; 20], [u64; 7]>();
    rem2::<[u8; 20], (u64, u64)>();
    rem2::<u64, (u64, u64)>();
    rem2::<[u8; 20], [u64; 2]>();
    rem2::<u64, [u64; 2]>();
    rem2::<[u8; 20], (NonZeroU64, u64)>();
    rem2::<u64, (NonZeroU64, u64)>();
    rem2::<[u8; 20], (u64, NonZeroU64)>();
    rem2::<u64, (u64, NonZeroU64)>();
    rem2::<[u8; 20], (u64, bool)>();
    rem2::<u64, (u64, bool)>();
    rem2::<[u8; 20], (bool, u64)>();
    rem2::<u64, (bool, u64)>();
    rem2::<[u8; 20], (u64, u32)>();
    rem2::<u64, (u64, u32)>();
    rem2::<[u8; 20], (u32, u64)>();
    rem2::<u64, (u32, u64)>();
    full::<u32, (u64, bool)>();
    full::<u32, (bool, u64)>();
    full::<u32, (u64, u8)>();
    full::<u32, (u64, Option<bool>)>();
    full::<char, (u64, bool)>();
    full::<char, (bool, u64)>();
    full::<char, (u64, u8)>();
    full::<char, (u64, Option<bool>)>();
    full::<NonZeroU32, (u64, bool)>();
    full::<NonZeroU32, (bool, u64)>();
    full::<NonZeroU32, (u64, u8)>();
    full::<NonZeroU32, (u64, Option<bool>)>();
    full::<i32, (u64, bool)>();
    full::<i32, (bool, u64)>();
    full::<i32, (u64, u8)>();
    full::<i32, (u64, Option<bool>)>();
    ie::<(u64, bool), [u64; 5]>();
    ie::<(u64, bool), Option<[u64; 4]>>();
    ie::<(bool, u64), [u64; 5]>();
    ie::<(bool, u64), Option<[u64; 4]>>();
    ie::<(NonZeroU64, u64), [u64; 5]>();
    ie::<(NonZeroU64, u64), Option<[u64; 4]>>();
    ie::<(u64, NonZeroU64), [u64; 5]>();
    ie::<(u64, NonZeroU64), Option<[u64; 4]>>();
    ie::<(char, u64), [u64; 5]>();
    ie::<(char, u64), Option<[u64; 4]>>();
    ie::<(u32, bool, u64), [u64; 5]>();
    ie::<(u32, bool, u64), Option<[u64; 4]>>();
}
