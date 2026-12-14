#![forbid(unsafe_code)]
#![allow(dead_code)]
//! kvnode reviewer probe 2: std-only BTreeSet/BTreeMap instantiations through fn pointers, one #[inline(never)]
//! context per (K, V).
//! (a) 16-byte Aggregate-ABI keys whose u64 tag at +0 uses the seven values 0..=6 (so Option<K> takes niche 7):
//!     nested Option/Result over Result<Result<u64, u64>, bool> or Result<Option<u64>, bool>, inserted with V = ()
//!     through BTreeSet::insert, BTreeMap::insert and an out-of-line VacantEntry::insert_entry.
//! (b) BTreeMap range contexts over (u32 reversed, u64) keys with u64 values, where `start > end` goes through
//!     PartialOrd::partial_cmp (Wrapping/Saturating of a (Reverse<u32>, u64) tuple) or through tuple chaining.
use core::cmp::Reverse;
use core::hint::black_box;
use core::num::{Saturating, Wrapping};
use core::ops::{Bound, Range, RangeFrom, RangeFull, RangeInclusive, RangeTo};
use std::collections::btree_map::{self, BTreeMap};
use std::collections::BTreeSet;

#[inline(never)]
pub fn set<K: Ord + 'static>() {
    black_box(BTreeSet::<K>::insert as fn(&mut BTreeSet<K>, K) -> bool);
}
#[inline(never)]
pub fn ins<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
}
#[inline(never)]
pub fn ie<K: Ord + 'static, V: 'static>() {
    black_box(btree_map::VacantEntry::<'static, K, V>::insert_entry
        as fn(btree_map::VacantEntry<'static, K, V>, V) -> btree_map::OccupiedEntry<'static, K, V>);
}
#[inline(never)]
pub fn agg<K: Ord + 'static>() {
    set::<K>();
    ins::<(K,), ()>();
    ie::<((K,),), ()>();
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
pub fn rbb<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::range::<K, (Bound<K>, Bound<K>)> as fn(&BTreeMap<K, V>, (Bound<K>, Bound<K>)) -> btree_map::Range<'_, K, V>);
}

type R2 = Result<Result<u64, u64>, bool>;
type O2 = Result<Option<u64>, bool>;
type RW = (Reverse<u32>, u64);

#[inline(never)]
pub fn run_all(_n: usize) {
    agg::<Option<Option<Option<Option<R2>>>>>();
    agg::<Result<Result<Result<Result<R2, bool>, bool>, bool>, bool>>();
    agg::<Option<Option<Option<Option<O2>>>>>();
    agg::<Result<Result<Result<Result<O2, u8>, u8>, u8>, u8>>();
    ops::<Wrapping<RW>, u64>();
    rbb::<(Wrapping<RW>,), u64>();
    ops::<Saturating<RW>, u64>();
    rbb::<(Saturating<RW>,), u64>();
    ops::<RW, u64>();
    rbb::<(RW,), u64>();
    ops::<Wrapping<(Reverse<u32>, u64, ())>, u64>();
}
