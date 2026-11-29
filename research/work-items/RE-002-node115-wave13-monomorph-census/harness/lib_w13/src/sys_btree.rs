#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::{CU128, CU32, CU64, CU8, DU64};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

#[inline(never)]
fn ex_bt<K: Ord + Clone + 'static, V: Clone + Default + 'static>(k1: K, k2: K, v1: V, v2: V) {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    m.insert(k1.clone(), v1.clone());
    match m.entry(k2.clone()) {
        Entry::Vacant(e) => { e.insert(v2.clone()); }
        Entry::Occupied(mut o) => { o.insert(v2.clone()); }
    }
    let _ = core::hint::black_box(m.entry(k1.clone()).or_insert_with(V::default));
    if let Entry::Occupied(o) = m.entry(k2.clone()) {
        let _ = core::hint::black_box(o.remove());
    }
    let _ = core::hint::black_box(m.first_entry().map(|e| e.remove()));
    let _ = core::hint::black_box(m.last_entry().map(|e| e.remove()));
    m.insert(k1.clone(), v1.clone());
    m.insert(k2.clone(), v2.clone());

    // Iterators: forward + reverse + range + into_iter (hits btree/navigate.rs!)
    for (k, v) in m.iter() { core::hint::black_box((k, v)); }
    for (k, v) in m.iter().rev() { core::hint::black_box((k, v)); }
    for (k, v) in m.iter_mut() { core::hint::black_box((k, v)); }
    for (k, v) in m.iter_mut().rev() { core::hint::black_box((k, v)); }
    for (k, v) in m.range(k1.clone()..=k2.clone()) { core::hint::black_box((k, v)); }
    for (k, v) in m.range(k1.clone()..=k2.clone()).rev() { core::hint::black_box((k, v)); }
    for (k, v) in m.range_mut(k1.clone()..=k2.clone()) { core::hint::black_box((k, v)); }

    let mut m2 = m.clone();
    let _ = core::hint::black_box(m2.pop_first());
    let _ = core::hint::black_box(m2.pop_last());
    let mut m3 = m.split_off(&k2);
    m2.append(&mut m3);
    m2.retain(|k, _| core::hint::black_box(k == &k1));
    let mut it1 = m.clone().into_iter();
    while let Some(x) = it1.next() { core::hint::black_box(x); }
    let mut it2 = m2.into_iter();
    while let Some(x) = it2.next_back() { core::hint::black_box(x); }

    let m4: BTreeMap<K, V> = [(k1, v1), (k2, v2)].into_iter().collect();
    core::hint::black_box((m, m4));
}

#[inline(never)]
fn ex_bs<K: Ord + Clone + 'static>(k1: K, k2: K) {
    let mut s: BTreeSet<K> = BTreeSet::new();
    s.insert(k1.clone());
    s.insert(k2.clone());
    for k in s.iter().rev() { core::hint::black_box(k); }
    for k in s.range(k1.clone()..=k2.clone()) { core::hint::black_box(k); }
    let mut s2 = s.split_off(&k2);
    let _ = core::hint::black_box(s.pop_first());
    let _ = core::hint::black_box(s2.pop_last());
    s.append(&mut s2);
    for k in s.into_iter().rev() { core::hint::black_box(k); }
}

macro_rules! sweep_bt {
    ($k1:expr, $k2:expr) => {
        ex_bt($k1.clone(), $k2.clone(), (), ());
        ex_bt($k1.clone(), $k2.clone(), false, true);
        ex_bt($k1.clone(), $k2.clone(), 0u8, 1u8);
        ex_bt($k1.clone(), $k2.clone(), 0u32, 1u32);
        ex_bt($k1.clone(), $k2.clone(), 0u64, 1u64);
        ex_bt($k1.clone(), $k2.clone(), 0u128, 1u128);
        ex_bt($k1.clone(), $k2.clone(), CU32::<3>::default(), CU32::<3>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<2>::default(), CU64::<2>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<3>::default(), CU64::<3>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<4>::default(), CU64::<4>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<5>::default(), CU64::<5>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<6>::default(), CU64::<6>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<8>::default(), CU64::<8>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<10>::default(), CU64::<10>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<12>::default(), CU64::<12>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<16>::default(), CU64::<16>::default());
        ex_bt($k1.clone(), $k2.clone(), String::new(), String::from("v"));
        ex_bt($k1.clone(), $k2.clone(), Vec::<u8>::new(), Vec::<u8>::new());
        ex_bt($k1.clone(), $k2.clone(), DU64::<1>::default(), DU64::<1>::default());
        ex_bt($k1.clone(), $k2.clone(), DU64::<2>::default(), DU64::<2>::default());
        ex_bt($k1.clone(), $k2.clone(), DU64::<3>::default(), DU64::<3>::default());
        ex_bt($k1.clone(), $k2.clone(), DU64::<4>::default(), DU64::<4>::default());
        ex_bt($k1.clone(), $k2.clone(), DU64::<6>::default(), DU64::<6>::default());
        ex_bt($k1.clone(), $k2.clone(), DU64::<8>::default(), DU64::<8>::default());
        ex_bt($k1.clone(), $k2.clone(), DU64::<12>::default(), DU64::<12>::default());
        ex_bs($k1.clone(), $k2.clone());
    };
}

pub fn run_btree(_n: usize) {
    sweep_bt!(0u8, 1u8);
    sweep_bt!(0u16, 1u16);
    sweep_bt!(0u32, 1u32);
    sweep_bt!(0u64, 1u64);
    sweep_bt!(0u128, 1u128);
    sweep_bt!(CU8::<20>::default(), CU8::<20>([1; 20]));
    sweep_bt!(CU8::<32>::default(), CU8::<32>([1; 32]));
    sweep_bt!(CU32::<3>::default(), CU32::<3>([1; 3]));
    sweep_bt!(CU64::<2>::default(), CU64::<2>([1; 2]));
    sweep_bt!(CU64::<3>::default(), CU64::<3>([1; 3]));
    sweep_bt!(CU64::<4>::default(), CU64::<4>([1; 4]));
    sweep_bt!(CU128::<2>::default(), CU128::<2>([1; 2]));
    sweep_bt!(String::new(), String::from("a"));
    sweep_bt!(DU64::<2>::default(), DU64::<2>([1; 2]));
    sweep_bt!(DU64::<3>::default(), DU64::<3>([1; 3]));
    sweep_bt!(DU64::<4>::default(), DU64::<4>([1; 4]));
    sweep_bt!((0u32, 0u64), (1u32, 1u64));
    sweep_bt!((0u64, 0u64), (1u64, 1u64));
}
