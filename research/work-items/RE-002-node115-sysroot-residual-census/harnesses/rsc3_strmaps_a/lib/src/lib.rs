//! strmaps round 3 (insert / remove / drop profile, default codegen-units): BTreeSet/BTreeMap insert,
//! entry().or_insert, remove and drop, and VecDeque::insert/insert_mut, over std key/value types solved from #115:
//! - a 152-byte key (six Strings at 0..0x90, a u64 at 0x90, as (String x 6, u64) lays out): leaf 0x698, keys at 8,
//!   0x98 stride; drop glue frees six Strings at 0..0x78 (0x370c840, 0x34c4f80, 0x4c37410).
//! - nested BTreeMap<[u8; 20], BTreeMap<K2, V2>> drops and IntoIter (outer leaf 0x1f0, inner leaf 0xc0).
//! - a [u8; 20] key with an 88-byte (String, String, [u64; 5]) value: leaf 0x4b0 (vals at 8, keys at 0x3d0);
//!   the value glue frees two Strings at 0/0x18 (0x3711030, 0x3517560, 0x3712d20).
//! Instantiated through fn pointers only: no harness closure appears in a std generic argument.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

/// Layout stand-ins: plain types with no impls (field drops only).
pub mod standin {
    /// 112 bytes: 24 bytes of plain data, two Strings at 0x18/0x30, 40 bytes of plain data.
    #[repr(C)]
    pub struct T112 { pub a: [u8; 24], pub s: String, pub t: String, pub b: [u64; 5] }
}

pub fn ent<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K, v: V) {
    m.entry(k).or_insert(v);
}

pub fn rem_entry<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K) -> Option<(K, V)> {
    match m.entry(k) {
        std::collections::btree_map::Entry::Occupied(o) => Some(o.remove_entry()),
        std::collections::btree_map::Entry::Vacant(_) => None,
    }
}

#[inline(never)]
pub fn map<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
    black_box(ent::<K, V> as fn(&mut BTreeMap<K, V>, K, V));
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(BTreeMap::<K, V>::remove_entry::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<(K, V)>);
    black_box(rem_entry::<K, V> as fn(&mut BTreeMap<K, V>, K) -> Option<(K, V)>);
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}

#[inline(never)]
pub fn set<K: Ord + 'static>() {
    black_box(BTreeSet::<K>::insert as fn(&mut BTreeSet<K>, K) -> bool);
    black_box(BTreeSet::<K>::replace as fn(&mut BTreeSet<K>, K) -> Option<K>);
    black_box(BTreeSet::<K>::remove::<K> as fn(&mut BTreeSet<K>, &K) -> bool);
    black_box(core::ptr::drop_in_place::<BTreeSet<K>> as unsafe fn(*mut BTreeSet<K>));
}

#[inline(never)]
pub fn dq<T: 'static>() {
    black_box(VecDeque::<T>::insert as fn(&mut VecDeque<T>, usize, T));
    black_box(VecDeque::<T>::insert_mut as for<'a> fn(&'a mut VecDeque<T>, usize, T) -> &'a mut T);
    black_box(VecDeque::<T>::push_back as fn(&mut VecDeque<T>, T));
    black_box(core::ptr::drop_in_place::<VecDeque<T>> as unsafe fn(*mut VecDeque<T>));
}

/// IntoIter next/next_back and drop as well as the map drop, so `dying_next` keeps several callers.
#[inline(never)]
pub fn into<K: 'static, V: 'static>() {
    black_box(<std::collections::btree_map::IntoIter<K, V> as Iterator>::next
        as fn(&mut std::collections::btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(core::ptr::drop_in_place::<std::collections::btree_map::IntoIter<K, V>>
        as unsafe fn(*mut std::collections::btree_map::IntoIter<K, V>));
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}

#[inline(never)]
pub fn drop_only<T: 'static>() {
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

type S = String;
type V88 = (S, S, [u64; 5]);

pub fn run_all(_n: usize) -> usize {
    set::<(S, S, S, S, S, S, u64)>();
    map::<(S, S, S, S, S, S, u64), ()>();
    set::<([S; 6], u64)>();
    map::<[u8; 20], V88>();
    map::<[u8; 20], (S, S, [u8; 40])>();
    dq::<([u8; 20], V88)>();
    dq::<standin::T112>();
    drop_only::<BTreeMap<[u8; 20], BTreeMap<u64, u64>>>();
    into::<[u8; 20], BTreeMap<u64, u64>>();
    into::<[u8; 20], BTreeSet<[u64; 2]>>();
    drop_only::<BTreeMap<[u8; 20], BTreeSet<[u64; 2]>>>();
    drop_only::<BTreeMap<[u8; 20], BTreeMap<u32, [u32; 3]>>>();
    0
}
