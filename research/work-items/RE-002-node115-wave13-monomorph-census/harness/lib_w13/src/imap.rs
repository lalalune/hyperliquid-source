#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::{CU64, DU64};
use indexmap::{IndexMap, IndexSet};
use std::hash::Hash;

#[inline(never)]
fn ex_im<K: Eq + Hash + Ord + Clone + 'static, V: Clone + 'static>(k1: K, k2: K, v1: V, v2: V) {
    let mut m: IndexMap<K, V> = IndexMap::new();
    m.insert(k1.clone(), v1.clone());
    m.entry(k2.clone()).or_insert(v2.clone());
    let _ = core::hint::black_box(m.get(&k1));
    let _ = core::hint::black_box(m.swap_remove(&k1));
    let _ = core::hint::black_box(m.shift_remove(&k2));
    m.reserve(16);
    m.sort_keys();
    let m2 = m.clone();
    for kv in m2.into_iter() {
        core::hint::black_box(kv);
    }
    core::hint::black_box(m);
}

#[inline(never)]
fn ex_is<K: Eq + Hash + Ord + Clone + 'static>(k1: K, k2: K) {
    let mut s: IndexSet<K> = IndexSet::new();
    s.insert(k1.clone());
    s.insert(k2.clone());
    let _ = core::hint::black_box(s.swap_remove(&k1));
    let _ = core::hint::black_box(s.shift_remove(&k2));
    s.reserve(16);
    let s2 = s.clone();
    core::hint::black_box((s, s2));
}

macro_rules! sweep_im {
    ($k1:expr, $k2:expr) => {
        ex_im($k1.clone(), $k2.clone(), (), ());
        ex_im($k1.clone(), $k2.clone(), 0u32, 1u32);
        ex_im($k1.clone(), $k2.clone(), 0u64, 1u64);
        ex_im($k1.clone(), $k2.clone(), 0u128, 1u128);
        ex_im($k1.clone(), $k2.clone(), CU64::<2>::default(), CU64::<2>::default());
        ex_im($k1.clone(), $k2.clone(), CU64::<3>::default(), CU64::<3>::default());
        ex_im($k1.clone(), $k2.clone(), CU64::<4>::default(), CU64::<4>::default());
        ex_im($k1.clone(), $k2.clone(), CU64::<6>::default(), CU64::<6>::default());
        ex_im($k1.clone(), $k2.clone(), CU64::<8>::default(), CU64::<8>::default());
        ex_im($k1.clone(), $k2.clone(), Vec::<u8>::new(), Vec::<u8>::new());
        ex_im($k1.clone(), $k2.clone(), String::new(), String::new());
        ex_im($k1.clone(), $k2.clone(), DU64::<2>::default(), DU64::<2>::default());
        ex_im($k1.clone(), $k2.clone(), DU64::<4>::default(), DU64::<4>::default());
        ex_im($k1.clone(), $k2.clone(), DU64::<8>::default(), DU64::<8>::default());
        ex_is($k1.clone(), $k2.clone());
    };
}

pub fn run_imap(_n: usize) {
    sweep_im!(0u32, 1u32);
    sweep_im!(0u64, 1u64);
    sweep_im!(0u128, 1u128);
    sweep_im!([0u8; 20], [1u8; 20]);
    sweep_im!([0u8; 32], [1u8; 32]);
    sweep_im!(String::new(), String::from("a"));
    sweep_im!((0u64, 0u64), (1u64, 1u64));
}
