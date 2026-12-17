//! Partition A1 insert layouts (insert, remove, clone, collect profile): BTreeMap<K, V>::insert, entry().or_insert and
//! BTreeSet<K>::insert over std key/value types whose layouts were read from #115's
//! VacantEntry::insert_entry bodies (leaf size, key/value strides, by-register or by-pointer passing).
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
    // 16-byte keys, zero-sized values (leaf 0xc0): 0x26d4e50/0x3710120 (pair in registers),
    // 0x26d5bb0/0x370c9e0 (by pointer), 0x26d5e10/0x3711350 (byte at 0, u64 at 8).
    set::<(u64, u64)>();
    set::<[u64; 2]>();
    set::<[u8; 16]>();
    set::<[u32; 4]>();
    set::<(u32, u32, u64)>();
    set::<(bool, u64)>();
    set::<(u64, bool)>();
    set::<(u8, u64)>();
    set::<(u64, u8)>();
    set::<Option<u64>>();
    // 21-byte align-1 keys (leaf 0xf8): 0x37058d0/0x370c600.
    set::<[u8; 21]>();
    set::<([u8; 20], u8)>();
    set::<(u8, [u8; 20])>();
    set::<([u8; 20], bool)>();
    // 24-byte keys (leaf 0x118): 0x370f320.
    set::<[u64; 3]>();
    set::<(u64, u64, u64)>();
    set::<[u8; 24]>();
    // 48-byte keys (leaf 0x220): 0x370f9b0.
    set::<[u64; 6]>();
    set::<[u8; 48]>();
    // 16-byte key by pointer, 40-byte value (leaf 0x278): 0x26d6800/0x370fee0.
    map::<[u64; 2], [u64; 5]>();
    map::<[u8; 16], [u64; 5]>();
    map::<[u64; 2], [u8; 40]>();
    map::<[u8; 16], [u8; 40]>();
    // 16-byte key by pointer, 8-byte value (leaf 0x118): 0x26d8ad0.
    map::<[u64; 2], u64>();
    map::<[u8; 16], u64>();
    // 16-byte key, 32-byte value (leaf 0x220): 0x3706d00.
    map::<[u64; 2], [u64; 4]>();
    map::<[u8; 16], [u8; 32]>();
    map::<[u64; 2], [u8; 32]>();
    map::<[u8; 16], [u64; 4]>();
    // 20-byte key, 36-byte value (leaf 0x278): 0x26d8e50.
    map::<[u8; 20], [u8; 36]>();
    map::<[u8; 20], [u32; 9]>();
    map::<[u8; 20], ([u8; 32], u32)>();
    map::<[u8; 20], ([u8; 20], [u8; 16])>();
    // 20-byte key, two-byte value in two registers (leaf 0x100): 0x370bc10.
    map::<[u8; 20], (u8, u8)>();
    map::<[u8; 20], (bool, bool)>();
    map::<[u8; 20], (bool, u8)>();
    map::<[u8; 20], (u8, bool)>();
    // 64-byte key, 40-byte value (leaf 0x488): 0x3710370.
    map::<[u64; 8], [u64; 5]>();
    map::<[u8; 64], [u64; 5]>();
    map::<[u64; 8], [u8; 40]>();
    // 12-byte key, String value (leaf 0x198): 0x37107c0.
    map::<(u32, u32, u32), S>();
    map::<[u32; 3], S>();
    map::<[u32; 3], Vec<u8>>();
    // 16-byte (u64, byte) key, String value (leaf 0x1c8): 0x3711c00.
    map::<(u64, u8), S>();
    map::<(u64, bool), S>();
    map::<(u8, u64), S>();
    map::<(u64, u8), Vec<u8>>();
    // String key, (String, Option<String>) value (leaf 0x328): 0x156de40 + 0x148b480.
    map::<S, (S, OS)>();
    map::<S, (OS, S)>();
    map::<S, (S, Option<Vec<u8>>)>();
    map::<S, (Vec<u8>, OS)>();
    0
}
