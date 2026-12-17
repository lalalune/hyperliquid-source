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
pub fn ent<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::entry as fn(&'static mut BTreeMap<K, V>, K) -> btree_map::Entry<'static, K, V>);
    black_box(btree_map::VacantEntry::<'static, K, V>::insert as fn(btree_map::VacantEntry<'static, K, V>, V) -> &'static mut V);
}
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
pub fn ins<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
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
pub fn orem<K: Ord + 'static, V: 'static>() {
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove as fn(btree_map::OccupiedEntry<'static, K, V>) -> V);
}
#[inline(never)]
pub fn pf1<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
}
#[inline(never)]
pub fn re<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove_entry::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<(K, V)>);
}
#[inline(never)]
pub fn rem2<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(BTreeMap::<K, V>::range::<K, RangeInclusive<K>> as fn(&BTreeMap<K, V>, RangeInclusive<K>) -> btree_map::Range<'_, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, RangeFrom<K>> as fn(&BTreeMap<K, V>, RangeFrom<K>) -> btree_map::Range<'_, K, V>);
}
#[inline(never)]
pub fn rm1<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
}
#[inline(never)]
pub fn rrg<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::range::<K, Range<K>> as fn(&BTreeMap<K, V>, Range<K>) -> btree_map::Range<'_, K, V>);
}
#[inline(never)]
pub fn sins<K: Ord + 'static>() {
    black_box(BTreeSet::<K>::insert as fn(&mut BTreeSet<K>, K) -> bool);
}
#[inline(never)]
pub fn srm<K: Ord + 'static>() {
    black_box(BTreeSet::<K>::remove::<K> as fn(&mut BTreeSet<K>, &K) -> bool);
}

#[inline(never)]
pub fn run_all(_n: usize) {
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
    sins::<[u8; 20]>();
    ins::<[u8; 20], ()>();
    sins::<(u8, u64)>();
    ins::<(u8, u64), ()>();
    sins::<Option<u64>>();
    ins::<Option<u64>, ()>();
    sins::<(bool, u64)>();
    ins::<(bool, u64), ()>();
    srm::<((bool, u64),)>();
    srm::<((u8, u64),)>();
    rm1::<u64, (u64, bool, [u8; 79])>();
    rem2::<(u64,), (u64, bool, [u8; 79])>();
    orem::<((u64,),), (u64, bool, [u8; 79])>();
    re::<(((u64,),),), (u64, bool, [u8; 79])>();
    rm1::<i64, (u64, bool, [u8; 79])>();
    rem2::<(i64,), (u64, bool, [u8; 79])>();
    orem::<((i64,),), (u64, bool, [u8; 79])>();
    re::<(((i64,),),), (u64, bool, [u8; 79])>();
    rm1::<[u8; 20], u32>();
    rm1::<[u8; 20], i32>();
    rm1::<[u8; 20], f32>();
    rm1::<[u8; 20], char>();
    rm1::<[u8; 20], NonZeroU32>();
    rm1::<[u8; 20], [u8; 4]>();
    rm1::<[u8; 20], (u16, u16)>();
    rm1::<[u8; 20], String>();
    rm1::<[u8; 20], Vec<u8>>();
    rm1::<[u8; 20], Vec<u64>>();
    rm1::<[u8; 20], std::ffi::OsString>();
    rm1::<[u8; 20], std::path::PathBuf>();
    rm1::<[u8; 20], Vec<[u8; 20]>>();
    re::<[u8; 32], [u8; 8]>();
    re::<[u8; 32], (u32, u32)>();
    re::<[u8; 32], [u32; 2]>();
    re::<[u8; 32], (u32, f32)>();
    re::<[u8; 32], [u16; 4]>();
    re::<[u8; 32], (u32, [u8; 4])>();
    pf1::<NonZeroU32, u64>();
    pf1::<char, u64>();
    pf1::<u32, u64>();
    pf1::<[u32; 3], ()>();
    pf1::<(u32, u32, u32), ()>();
    pf1::<u64, u32>();
    pf1::<u64, NonZeroU32>();
    pf1::<u64, char>();
    pf1::<(u32, u32), u32>();
    pf1::<u64, &'static str>();
    pf1::<u64, &'static [u8]>();
    pf1::<u64, Box<str>>();
    pf1::<u64, (NonZeroU64, u64)>();
    pf1::<u64, Box<[u8]>>();
    pf1::<u64, std::sync::Arc<str>>();
    ops::<u64, (u64, f64)>();
    rrg::<u64, (i64, u64)>();
    ins::<(), BTreeMap<String, Option<String>>>();
    ent::<((),), BTreeMap<String, Option<String>>>();
    ins::<BTreeMap<String, Option<String>>, ()>();
    ent::<(BTreeMap<String, Option<String>>,), ()>();
    ins::<(), BTreeMap<std::ffi::OsString, Option<std::ffi::OsString>>>();
    ent::<((),), BTreeMap<std::ffi::OsString, Option<std::ffi::OsString>>>();
    ins::<(), Box<dyn std::any::Any + Send>>();
    ent::<((),), Box<dyn std::any::Any + Send>>();
    ins::<(), Box<dyn std::any::Any + Send + Sync>>();
    ent::<((),), Box<dyn std::any::Any + Send + Sync>>();
    ins::<(), Box<dyn std::error::Error + Send + Sync>>();
    ent::<((),), Box<dyn std::error::Error + Send + Sync>>();
}
