//! nestedmaps package, insert profile: BTreeMap<K, V>::insert / entry().or_insert, BTreeSet<K>::insert,
//! VecDeque<T>::insert / insert_mut and drop glue over nested std types whose layouts were read from #115:
//! two-variant `Result<VecDeque<(K, V)>, BTreeMap<K, V>>` (and `BTreeSet`) pairs whose drop glue matches the
//! #115 glue bodies (VecDeque dealloc or BTreeMap IntoIter::dying_next by the cap niche), keyed by 32-byte keys.
//! Instantiated through fn pointers only: no harness closure appears in a std generic argument.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

/// Layout stand-ins with no impls: 32 bytes of plain data before the owning fields.
pub mod standin {
    /// 96 bytes: the owning 64-byte field at 0x20.
    #[repr(C)]
    pub struct P96<X> { pub a: [u64; 4], pub x: X }
    /// 96 bytes: two owning 32-byte fields at 0x20 and 0x40.
    #[repr(C)]
    pub struct F96<A, B> { pub a: [u64; 4], pub r1: A, pub r2: B }
}
use standin::*;

pub type K32 = [u8; 32];
pub type K20 = [u8; 20];
pub type R1 = Result<VecDeque<(K32, [u64; 9])>, BTreeMap<K32, [u64; 9]>>;
pub type R1r = Result<BTreeMap<K32, [u64; 9]>, VecDeque<(K32, [u64; 9])>>;
pub type R2a = Result<VecDeque<(K20, [u64; 9])>, BTreeMap<K20, [u64; 9]>>;
pub type R2ar = Result<BTreeMap<K20, [u64; 9]>, VecDeque<(K20, [u64; 9])>>;
pub type R2b = Result<VecDeque<(K20, [u32; 13])>, BTreeMap<K20, [u32; 13]>>;
pub type R3 = Result<VecDeque<(K20, [u32; 3])>, BTreeMap<K20, [u32; 3]>>;
pub type R4 = Result<VecDeque<(u32, [u32; 2])>, BTreeMap<u32, [u32; 2]>>;
pub type R5 = Result<VecDeque<K32>, BTreeSet<K32>>;
pub type R6 = Result<VecDeque<()>, BTreeSet<()>>;
pub type R7 = Result<VecDeque<K20>, BTreeSet<K20>>;
pub type T64a = (R1, R2a);
pub type T64ar = (R1r, R2ar);
pub type T64b = (R1, R2b);
pub type T64c = (R3, R4);
pub type T64d = (R5, R6);
pub type T64e = (R5, R7);

pub fn ent<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K, v: V) {
    m.entry(k).or_insert(v);
}

#[inline(never)]
pub fn map<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
    black_box(ent::<K, V> as fn(&mut BTreeMap<K, V>, K, V));
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}

#[inline(never)]
pub fn set<K: Ord + 'static>() {
    black_box(BTreeSet::<K>::insert as fn(&mut BTreeSet<K>, K) -> bool);
    black_box(core::ptr::drop_in_place::<BTreeSet<K>> as unsafe fn(*mut BTreeSet<K>));
}

#[inline(never)]
pub fn push<T>(d: &mut VecDeque<T>, v: T) {
    d.push_back(v);
}

#[inline(never)]
pub fn dq<T: 'static>() {
    black_box(VecDeque::<T>::insert as fn(&mut VecDeque<T>, usize, T));
    black_box(VecDeque::<T>::insert_mut as for<'a> fn(&'a mut VecDeque<T>, usize, T) -> &'a mut T);
    black_box(push::<T> as fn(&mut VecDeque<T>, T));
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

#[inline(never)]
pub fn setops<K: Ord + 'static>() {
    black_box(BTreeSet::<K>::difference as for<'a> fn(&'a BTreeSet<K>, &'a BTreeSet<K>) -> btree_set::Difference<'a, K>);
    black_box(BTreeSet::<K>::intersection as for<'a> fn(&'a BTreeSet<K>, &'a BTreeSet<K>) -> btree_set::Intersection<'a, K>);
    black_box(BTreeSet::<K>::is_subset as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(BTreeSet::<K>::is_disjoint as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
}

#[inline(never)]
pub fn drp<T: 'static>() {
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

/// IntoIter::next of an inner map, so that its IntoIter::dying_next has a second caller and stays
/// out of line (as the registered #115 dying_next windows are) while BTreeMap::drop inlines into the pair glue.
#[inline(never)]
pub fn it<K: 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
}

#[inline(never)]
pub fn sit<K: 'static>() {
    black_box(<btree_set::IntoIter<K> as Iterator>::next as fn(&mut btree_set::IntoIter<K>) -> Option<K>);
}

pub fn run_all(_n: usize) -> usize {
    // Inner-map IntoIter::next (dying_next keeps a second caller).
    it::<K32, [u64; 9]>();
    it::<K20, [u64; 9]>();
    it::<K20, [u32; 13]>();
    it::<K20, [u32; 3]>();
    it::<u32, [u32; 2]>();
    sit::<K32>();
    sit::<()>();
    sit::<K20>();
    // 32-byte key, 64-byte (Result, Result) value (leaf 0x430, values at 0, keys at 0x2c0):
    // 0x1c63d00/0x4c562f0 (glue gbbb6671fcb), 0x34eb890 (g6f3ba5acd3), 0x34d0c80 (g98696de212).
    map::<K32, T64a>();
    map::<K32, T64ar>();
    map::<K32, T64b>();
    map::<K32, T64d>();
    map::<K32, T64e>();
    map::<K32, T64c>();
    // Zero-sized key, 64-byte value (leaf 0x2d0): 0x35105d0 (gb024ad5bd3), 0x350c600 (g98696de212).
    map::<(), T64a>();
    map::<(), T64b>();
    map::<(), T64c>();
    map::<(), T64d>();
    set::<T64b>();
    set::<T64c>();
    set::<T64d>();
    // VecDeque insert_mut: 96-byte elements with the pair at 0x20, 64-byte pairs, flat 96-byte element.
    dq::<P96<T64a>>();
    dq::<P96<T64ar>>();
    dq::<P96<T64b>>();
    dq::<P96<T64d>>();
    dq::<F96<R5, R7>>();
    dq::<T64a>();
    dq::<T64b>();
    dq::<T64c>();
    dq::<T64d>();
    // 4-byte byte-array keys (leaf 0x38): 0x51d3ca0/0x51d43a0 insert, 0x5428670 difference.
    map::<[u8; 4], ()>();
    set::<[u8; 4]>();
    setops::<[u8; 4]>();
    // BTreeMap keyed by a 24-byte set with a 20-byte value (leaf 0x1f0): 0x2473ec0/0x5246570.
    drp::<BTreeMap<BTreeSet<[u8; 4]>, [u8; 20]>>();
    drp::<BTreeMap<BTreeSet<[u8; 4]>, [u32; 5]>>();
    drp::<BTreeMap<BTreeMap<[u8; 4], ()>, [u8; 20]>>();
    drp::<BTreeSet<(BTreeSet<[u8; 4]>, [u8; 20])>>();
    0
}
