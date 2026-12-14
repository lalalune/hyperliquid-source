#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Partition A2 clone_subtree layouts, two-CGU context with drop/iterator instantiations per map: <BTreeMap<K, V> as Clone>::clone (clone_subtree, drop_in_place on unwind)
//! over std Copy key/value tuples whose field widths and offsets were read from #115 clone_subtree bodies
//! (leaf size, key/value strides, per-field loads). Instantiated through fn pointers only: no harness closure,
//! comparator or other harness code in any std generic argument.
use core::hint::black_box;
use std::collections::{btree_map, BTreeMap, BTreeSet};

#[inline(never)]
pub fn cl<K: Clone + 'static, V: Clone + 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(core::ptr::drop_in_place::<btree_map::IntoIter<K, V>> as unsafe fn(*mut btree_map::IntoIter<K, V>));
    black_box(<btree_map::Iter<'static, K, V> as Iterator>::next as fn(&mut btree_map::Iter<'static, K, V>) -> Option<(&'static K, &'static V)>);
    black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
}
#[inline(never)]
pub fn cls<K: Clone + 'static>() {
    black_box(<BTreeSet<K> as Clone>::clone as fn(&BTreeSet<K>) -> BTreeSet<K>);
    black_box(core::ptr::drop_in_place::<BTreeSet<K>> as unsafe fn(*mut BTreeSet<K>));
}

type S = &'static str;
pub fn run_all(_n: usize) {
    // A: 32-byte key (u64, u64, u64, byte), u64 value (0x3921d90, 0x5221270)
    cl::<(u64, u64, u64, u8), u64>();
    cl::<(u64, u64, u64, bool), u64>();
    cl::<([u64; 3], u8), u64>();
    cl::<(u8, u64, u64, u64), u64>();
    cl::<(bool, u64, u64, u64), u64>();
    cl::<(u64, u64, u64, u8), i64>();
    // B: 48-byte key (16 bytes, f64, u64, u64, u32), u64 value (0x39228f0, 0x5237bc0)
    cl::<((u64, u64), f64, u64, u64, u32), u64>();
    cl::<((u64, u64), f64, u32, u64, u64), u64>();
    cl::<([u64; 2], f64, u64, u64, u32), u64>();
    cl::<((f64, f64), f64, u64, u64, u32), u64>();
    cl::<((u64, u64), f64, u32, (u64, u64)), u64>();
    // C: 24-byte key (8, 8, 4), 20-byte value (16 + 4) (0x5212910, 0x52133e0, 0x522ea30, 0x5239230, 0x3924260)
    cl::<(u64, u64, u32), [u32; 5]>();
    cl::<(u32, u64, u64), [u32; 5]>();
    cl::<(u64, u32, u64), [u32; 5]>();
    cl::<(f64, u64, u32), [u32; 5]>();
    cl::<(u32, u64, f64), [u32; 5]>();
    cl::<(u32, f64, u64), [u32; 5]>();
    cl::<(f64, u32, u64), [u32; 5]>();
    cl::<(u64, f64, u32), [u32; 5]>();
    cl::<(u64, u64, u32), (u32, u32, u32, u32, u32)>();
    cl::<(u32, u64, u64), (u32, u32, u32, u32, u32)>();
    cl::<(u64, u64, u32), [u8; 20]>();
    cl::<(u32, u64, u64), [u8; 20]>();
    // D: 24-byte key, 1-byte value (0x3924e00, 0x392aad0)
    cl::<String, bool>();
    cl::<String, u8>();
    cl::<Vec<u8>, bool>();
    cl::<(u64, u64, u64), bool>();
    cl::<[u64; 3], bool>();
    cl::<(S, u64), bool>();
    cl::<(u64, u64, u64), u8>();
    // E: 20-byte key, 21-byte value (0x5214e90)
    cl::<[u32; 5], [u8; 21]>();
    // F: 80-byte key, 20-byte value (0x5215300)
    cl::<[u64; 10], [u32; 5]>();
    cl::<[u32; 20], [u32; 5]>();
    cl::<[u64; 10], [u8; 20]>();
    // G: 20-byte key, two 1-byte fields (0x52180c0)
    cl::<[u32; 5], (u8, u8)>();
    cl::<[u32; 5], (bool, bool)>();
    cl::<[u32; 5], (bool, u8)>();
    cl::<[u32; 5], (u8, bool)>();
    cl::<[u8; 20], (u8, u8)>();
    cl::<[u8; 20], (bool, bool)>();
    // H: 16-byte key (u64, byte), 20-byte value (0x521d7f0)
    cl::<(u64, u8), [u32; 5]>();
    cl::<(u64, bool), [u32; 5]>();
    cl::<(u8, u64), [u32; 5]>();
    cl::<(bool, u64), [u32; 5]>();
    // I: 32-byte set keys (0x521dc40)
    cls::<([u8; 20], [u8; 12])>();
    cls::<([u8; 20], [u32; 3])>();
    cls::<([u32; 5], [u8; 12])>();
    cls::<([u32; 5], [u32; 3])>();
    cls::<[u8; 32]>();
    // L: 32-byte key (f64, 12, 12), 16-byte 16-aligned value (0x522dd50)
    cl::<(f64, [u32; 3], [u32; 3]), u128>();
    cl::<(f64, [u8; 12], [u8; 12]), u128>();
    cl::<(f64, [u32; 3], [u32; 3]), i128>();
    // M: 20-byte key, 36-byte value (33 data bytes) (0x5232960)
    cl::<[u32; 5], ([u32; 8], u8)>();
    cl::<[u32; 5], ([u32; 8], bool)>();
    cl::<[u32; 5], (u8, [u32; 8])>();
    cl::<[u8; 20], ([u32; 8], u8)>();
    // N: 176-byte key (172 data bytes), u64 value (0x5234050)
    cl::<([u64; 21], u32), u64>();
    cl::<([u64; 20], u64, u32), u64>();
    // O: 72-byte key (64 bytes then f64), u64 value (0x5235f60)
    cl::<([u64; 8], f64), u64>();
    cl::<((u64, u64, u64, u64, u64, u64, u64, u64), f64), u64>();
    // P: 16-byte set keys (0x523a4e0)
    cls::<(u64, u8)>();
    cls::<(u64, bool)>();
    cls::<u128>();
}
