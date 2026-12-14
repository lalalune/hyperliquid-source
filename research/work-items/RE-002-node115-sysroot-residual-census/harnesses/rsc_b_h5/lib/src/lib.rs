#![forbid(unsafe_code)]
#![allow(dead_code)]
//! std-only BTreeMap/BTreeSet two-iterator generics (skeptic check of partition B-btree-no-calls).
use core::hint::black_box;
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet};
#[inline(never)]
pub fn eq_map<K: Ord + 'static, V: Ord + 'static>() {
    black_box(<btree_map::Iter<'static, K, V> as Iterator>::eq::<btree_map::Iter<'static, K, V>> as fn(btree_map::Iter<'static, K, V>, btree_map::Iter<'static, K, V>) -> bool);
    black_box(<BTreeMap<K, V> as PartialEq>::eq as fn(&BTreeMap<K, V>, &BTreeMap<K, V>) -> bool);
    black_box(<BTreeMap<K, V> as Ord>::cmp as fn(&BTreeMap<K, V>, &BTreeMap<K, V>) -> core::cmp::Ordering);
    black_box(<BTreeMap<K, V> as PartialOrd>::partial_cmp as fn(&BTreeMap<K, V>, &BTreeMap<K, V>) -> Option<core::cmp::Ordering>);
}
#[inline(never)]
pub fn eq_set<K: Ord + 'static>() {
    black_box(<btree_set::Iter<'static, K> as Iterator>::eq::<btree_set::Iter<'static, K>> as fn(btree_set::Iter<'static, K>, btree_set::Iter<'static, K>) -> bool);
    black_box(<BTreeSet<K> as PartialEq>::eq as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(<BTreeSet<K> as Ord>::cmp as fn(&BTreeSet<K>, &BTreeSet<K>) -> core::cmp::Ordering);
    black_box(BTreeSet::<K>::is_subset as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(BTreeSet::<K>::is_disjoint as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(<btree_set::Union<'static, K> as Iterator>::next as fn(&mut btree_set::Union<'static, K>) -> Option<&'static K>);
    black_box(<btree_set::Intersection<'static, K> as Iterator>::next as fn(&mut btree_set::Intersection<'static, K>) -> Option<&'static K>);
    black_box(<btree_set::Difference<'static, K> as Iterator>::next as fn(&mut btree_set::Difference<'static, K>) -> Option<&'static K>);
    black_box(<btree_set::SymmetricDifference<'static, K> as Iterator>::next as fn(&mut btree_set::SymmetricDifference<'static, K>) -> Option<&'static K>);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    eq_map::<u64, u8>();
    eq_map::<u64, bool>();
    eq_map::<u64, u64>();
    eq_map::<u8, u64>();
    eq_map::<u32, u64>();
    eq_map::<u64, u32>();
    eq_map::<u64, u128>();
    eq_map::<String, u64>();
    eq_map::<u64, String>();
    eq_map::<[u8; 20], u64>();
    eq_map::<u64, [u8; 20]>();
    eq_map::<[u8; 32], u64>();
    eq_map::<u64, ()>();
    eq_map::<(u64, u64), u64>();
    eq_map::<u32, u32>();
    eq_map::<u16, u64>();
    eq_map::<String, String>();
    eq_set::<u8>();
    eq_set::<u16>();
    eq_set::<u32>();
    eq_set::<u64>();
    eq_set::<u128>();
    eq_set::<(u64, u64)>();
    eq_set::<[u8; 20]>();
    eq_set::<[u8; 32]>();
    eq_set::<String>();
    eq_set::<Vec<u8>>();
    eq_set::<(u64, u32)>();
    eq_set::<(u32, u32)>();
}
