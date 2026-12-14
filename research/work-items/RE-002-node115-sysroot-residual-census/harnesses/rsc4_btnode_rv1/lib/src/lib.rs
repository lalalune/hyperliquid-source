#![forbid(unsafe_code)]
#![allow(dead_code)]
//! btnode reviewer probe: BTreeMap removal / pop / range contexts over std-only layouts; every generic is instantiated
//! through a fn pointer in one #[inline(never)] context per (K, V); predicates are fn-pointer types, never closures.
use core::hint::black_box;
use std::collections::btree_map::{self, BTreeMap};
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::ops::{Bound, Range, RangeFrom, RangeFull, RangeInclusive, RangeTo};

type P<K, V> = fn(&K, &mut V) -> bool;

#[inline(never)]
pub fn ins<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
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
pub fn rm1<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
}
#[inline(never)]
pub fn rm_ret<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(BTreeMap::<K, V>::retain::<P<K, V>> as fn(&mut BTreeMap<K, V>, P<K, V>));
}
#[inline(never)]
pub fn rm_pop<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_last as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
}
#[inline(never)]
pub fn rm_re<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(BTreeMap::<K, V>::remove_entry::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<(K, V)>);
}
#[inline(never)]
pub fn pf1<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
}
#[inline(never)]
pub fn pf_pl<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_last as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
}
#[inline(never)]
pub fn pf_ret<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::retain::<P<K, V>> as fn(&mut BTreeMap<K, V>, P<K, V>));
}
#[inline(never)]
pub fn srm<K: Ord + 'static>() {
    black_box(BTreeSet::<K>::remove::<K> as fn(&mut BTreeSet<K>, &K) -> bool);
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

macro_rules! rmctx {
    ($k:ty, $v:ty) => {
        full::<$k, $v>();
        rm1::<($k,), $v>();
        rm_ret::<(($k,),), $v>();
        rm_pop::<((($k,),),), $v>();
        rm_re::<(((($k,),),),), $v>();
    };
}
macro_rules! pfctx {
    ($k:ty, $v:ty) => {
        pf1::<((((($k,),),),),), $v>();
        pf_pl::<(((((($k,),),),),),), $v>();
        pf_ret::<((((((($k,),),),),),),), $v>();
    };
}

#[inline(never)]
pub fn run_all(_n: usize) {
    // (u32, u64) key whose u32 sits after the u64 (tail () keeps both fields in the reordered prefix)
    ins::<(u32, u64, ()), u64>();
    ops::<(u32, u64, ()), u64>();
    rmctx!((u32, u64, ()), u64);
    pfctx!((u32, u64, ()), u64);
    // the same layout with the u32 compared in reverse (operands swapped in the key search)
    ins::<(Reverse<u32>, u64, ()), u64>();
    ops::<(Reverse<u32>, u64, ()), u64>();
    rmctx!((Reverse<u32>, u64, ()), u64);
    pfctx!((Reverse<u32>, u64, ()), u64);
    // NonZeroU32 keys with an 8-byte value: Option<(K, V)> niche in the key
    ins::<NonZeroU32, u64>();
    ops::<NonZeroU32, u64>();
    rmctx!(NonZeroU32, u64);
    pfctx!(NonZeroU32, u64);
    // u64 keys with 12-byte align-4 values niched in their first dword
    rmctx!(u64, (NonZeroU32, u32, u32));
    pfctx!(u64, (NonZeroU32, u32, u32));
    rmctx!(u64, (NonZeroU32, [u32; 2]));
    rmctx!(u64, (NonZeroU32, [u8; 8]));
    // [u8; 20] keys: 4-byte align-1 values, String, [u64; 2] in reduced contexts
    rmctx!([u8; 20], [u8; 4]);
    rmctx!([u8; 20], (u8, u8, u8, u8));
    rmctx!([u8; 20], ([u8; 2], [u8; 2]));
    rmctx!([u8; 20], (u8, [u8; 3]));
    rmctx!([u8; 20], ([u8; 3], u8));
    rmctx!([u8; 20], String);
    rmctx!([u8; 20], [u64; 2]);
    // (u8, u64) set keys
    rmctx!((u8, u64), ());
    srm::<(u8, u64)>();
    srm::<((u8, u64),)>();
}
