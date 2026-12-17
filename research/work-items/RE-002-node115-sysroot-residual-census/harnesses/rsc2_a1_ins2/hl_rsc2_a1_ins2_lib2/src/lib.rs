//! Partition A1 insert layouts (insert, remove, clone, collect profile): BTreeMap<K, V>::insert, entry().or_insert and
//! BTreeSet<K>::insert over std key/value types whose layouts were read from #115's
//! VacantEntry::insert_entry bodies (second round: niche-bearing 16-byte keys passed by pointer, Vec values) (leaf size, key/value strides, by-register or by-pointer passing).
//! Instantiated through fn pointers only: no harness closure appears in a std generic argument.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{btree_map, BTreeMap, BTreeSet};
use std::hint::black_box;

pub fn ent<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K, v: V) {
    m.entry(k).or_insert(v);
}

#[inline(never)]
pub fn map<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
    black_box(<BTreeMap<K, V> as FromIterator<(K, V)>>::from_iter::<std::vec::IntoIter<(K, V)>>
        as fn(std::vec::IntoIter<(K, V)>) -> BTreeMap<K, V>);
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(ent::<K, V> as fn(&mut BTreeMap<K, V>, K, V));
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}

#[inline(never)]
pub fn set<K: Ord + Clone + 'static>() {
    black_box(BTreeSet::<K>::insert as fn(&mut BTreeSet<K>, K) -> bool);
    black_box(BTreeSet::<K>::remove::<K> as fn(&mut BTreeSet<K>, &K) -> bool);
    black_box(<BTreeSet<K> as Clone>::clone as fn(&BTreeSet<K>) -> BTreeSet<K>);
    black_box(<BTreeSet<K> as FromIterator<K>>::from_iter::<std::vec::IntoIter<K>>
        as fn(std::vec::IntoIter<K>) -> BTreeSet<K>);
    black_box(core::ptr::drop_in_place::<BTreeSet<K>> as unsafe fn(*mut BTreeSet<K>));
}

type S = String;
type OS = Option<String>;

pub fn run_all(_n: usize) -> usize {
    // 16-byte keys passed by pointer whose niche puts them first in VacantEntry (key at 0, map at 0x10):
    // 0x26d5bb0/0x370c9e0 (zero-sized value), 0x26d6800/0x370fee0 (40-byte value),
    // 0x26d8ad0 (u64 value), 0x3706d00 (32-byte value).
    set::<(u64, u32, bool)>();
    set::<(u64, Option<u32>)>();
    set::<(bool, u32, u64)>();
    set::<(u64, u16, bool)>();
    map::<(u64, u32, bool), [u64; 5]>();
    map::<(u64, Option<u32>), [u64; 5]>();
    map::<(u64, u32, bool), u64>();
    map::<(u64, Option<u32>), u64>();
    map::<(u64, u32, bool), [u64; 4]>();
    map::<(u64, Option<u32>), [u64; 4]>();
    // (u64, bool) key with a Vec of 40-byte Copy elements (leaf 0x1c8): 0x3711c00.
    map::<(u64, bool), Vec<[u64; 5]>>();
    map::<(u64, u8), Vec<[u64; 5]>>();
    // 12-byte key with a Vec of 32-byte Copy elements (leaf 0x198): 0x37107c0.
    map::<[u32; 3], Vec<[u64; 4]>>();
    map::<(u32, u32, u32), Vec<[u64; 4]>>();
    0
}
