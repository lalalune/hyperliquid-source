#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::{CU128, CU16, CU32, CU64, CU8, DU128, DU32, DU64};
use std::collections::{btree_map, BTreeMap};

#[inline(never)]
fn ex_bt<K: Ord + Clone + 'static, V: Clone + 'static>(k1: K, k2: K, v1: V, v2: V) {
    let mut m: BTreeMap<K, V> = vec![(k1.clone(), v1.clone()), (k2.clone(), v2.clone())].into_iter().collect();
    m.insert(k1.clone(), v1.clone());
    m.entry(k2.clone()).or_insert(v2.clone());
    let _ = core::hint::black_box(m.get(&k1));
    let _ = core::hint::black_box(m.remove(&k1));
    for (k, v) in m.range(..) {
        core::hint::black_box((k, v));
    }
    for (k, v) in m.iter().rev() {
        core::hint::black_box((k, v));
    }
    let m2 = m.clone();
    let tail = m.split_off(&k2);
    let mut it: btree_map::IntoIter<K, V> = tail.into_iter();
    while let Some(kv) = it.next() {
        core::hint::black_box(kv);
    }
    let mut it2: btree_map::IntoIter<K, V> = m2.into_iter();
    while let Some(kv) = it2.next_back() {
        core::hint::black_box(kv);
    }
    core::hint::black_box(m);
}

macro_rules! sweep_bt {
    ($k1:expr, $k2:expr) => {
        ex_bt($k1.clone(), $k2.clone(), CU8::<12>::default(), CU8::<12>::default());
        ex_bt($k1.clone(), $k2.clone(), CU8::<24>::default(), CU8::<24>::default());
        ex_bt($k1.clone(), $k2.clone(), CU16::<4>::default(), CU16::<4>::default());
        ex_bt($k1.clone(), $k2.clone(), CU32::<2>::default(), CU32::<2>::default());
        ex_bt($k1.clone(), $k2.clone(), CU32::<4>::default(), CU32::<4>::default());
        ex_bt($k1.clone(), $k2.clone(), CU32::<6>::default(), CU32::<6>::default());
        ex_bt($k1.clone(), $k2.clone(), CU32::<8>::default(), CU32::<8>::default());
        ex_bt($k1.clone(), $k2.clone(), CU32::<10>::default(), CU32::<10>::default());
        ex_bt($k1.clone(), $k2.clone(), CU32::<12>::default(), CU32::<12>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<11>::default(), CU64::<11>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<13>::default(), CU64::<13>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<15>::default(), CU64::<15>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<18>::default(), CU64::<18>::default());
        ex_bt($k1.clone(), $k2.clone(), CU64::<32>::default(), CU64::<32>::default());
        ex_bt($k1.clone(), $k2.clone(), CU128::<2>::default(), CU128::<2>::default());
        ex_bt($k1.clone(), $k2.clone(), CU128::<3>::default(), CU128::<3>::default());
        ex_bt($k1.clone(), $k2.clone(), CU128::<4>::default(), CU128::<4>::default());
        ex_bt($k1.clone(), $k2.clone(), DU32::<4>::default(), DU32::<4>::default());
        ex_bt($k1.clone(), $k2.clone(), DU32::<6>::default(), DU32::<6>::default());
        ex_bt($k1.clone(), $k2.clone(), DU32::<8>::default(), DU32::<8>::default());
        ex_bt($k1.clone(), $k2.clone(), DU64::<9>::default(), DU64::<9>::default());
        ex_bt($k1.clone(), $k2.clone(), DU64::<11>::default(), DU64::<11>::default());
        ex_bt($k1.clone(), $k2.clone(), DU64::<14>::default(), DU64::<14>::default());
        ex_bt($k1.clone(), $k2.clone(), DU128::<2>::default(), DU128::<2>::default());
        ex_bt($k1.clone(), $k2.clone(), DU128::<3>::default(), DU128::<3>::default());
        ex_bt($k1.clone(), $k2.clone(), Some(0u64), Some(1u64));
        ex_bt($k1.clone(), $k2.clone(), BTreeMap::<u64, u64>::new(), BTreeMap::<u64, u64>::new());
    };
}

pub fn run_btree2(_n: usize) {
    sweep_bt!(0u32, 1u32);
    sweep_bt!(0u64, 1u64);
    sweep_bt!(0u128, 1u128);
    sweep_bt!([0u8; 20], [1u8; 20]);
    sweep_bt!([0u8; 32], [1u8; 32]);
    sweep_bt!(String::new(), String::from("a"));
    sweep_bt!((0u64, 0u64), (1u64, 1u64));
    sweep_bt!((0u64, 0u32), (1u64, 1u32));
}
