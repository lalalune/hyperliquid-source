#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::{CU128, CU32, CU64, CU8, DU64};
use hashbrown::{HashMap, HashSet, HashTable};
use std::collections::hash_map::RandomState as StdRandomState;
use std::hash::{BuildHasher, Hash};

#[inline(never)]
fn real_hash<T: Hash>(x: &T) -> u64 {
    let mut h = core::hint::black_box(0x9e3779b97f4a7c15u64);
    let s = StdRandomState::new();
    h ^= s.hash_one(x);
    h
}

#[inline(never)]
fn ex_ht<T: Default + Clone + Hash + Eq + 'static>(n: usize) {
    let hf: fn(&T) -> u64 = core::hint::black_box(real_hash::<T>);
    let target = core::hint::black_box(T::default());
    let mut t: HashTable<T> = HashTable::new();
    t.reserve(n, hf);
    let _ = core::hint::black_box(t.insert_unique(n as u64, T::default(), hf));
    let _ = core::hint::black_box(t.find(n as u64, |v| v == &target));
    let _ = core::hint::black_box(t.find_mut(n as u64, |v| v == &target));
    let _ = core::hint::black_box(t.entry(n as u64, |v| v == &target, hf));
    let _ = core::hint::black_box(t.find_entry(n as u64, |v| v == &target).ok().map(|e| e.remove()));
    t.shrink_to_fit(hf);
    let t2 = t.clone();
    t.clear();
    core::hint::black_box((t, t2));
}

#[inline(never)]
fn ex_hm_s<K: Eq + Hash + Clone + 'static, V: Clone + 'static, S: BuildHasher + Default + Clone + 'static>(
    k1: K, k2: K, v1: V, v2: V,
) {
    let mut m: HashMap<K, V, S> = HashMap::with_hasher(S::default());
    m.insert(k1.clone(), v1.clone());
    m.entry(k2.clone()).or_insert(v2.clone());
    let _ = core::hint::black_box(m.get(&k1));
    let _ = core::hint::black_box(m.get_mut(&k1));
    let _ = core::hint::black_box(m.remove(&k1));
    m.reserve(16);
    m.shrink_to_fit();
    let m2 = m.clone();
    m.clear();
    core::hint::black_box((m, m2));
}

#[inline(never)]
fn ex_hs_s<K: Eq + Hash + Clone + 'static, S: BuildHasher + Default + Clone + 'static>(k1: K, k2: K) {
    let mut s: HashSet<K, S> = HashSet::with_hasher(S::default());
    s.insert(k1.clone());
    s.insert(k2.clone());
    let _ = core::hint::black_box(s.remove(&k1));
    s.reserve(16);
    let s2 = s.clone();
    core::hint::black_box((s, s2));
}

macro_rules! sweep_hm {
    ($k1:expr, $k2:expr) => {
        ex_hm_s::<_, _, hashbrown::DefaultHashBuilder>($k1.clone(), $k2.clone(), (), ());
        ex_hm_s::<_, _, hashbrown::DefaultHashBuilder>($k1.clone(), $k2.clone(), 0u32, 1u32);
        ex_hm_s::<_, _, hashbrown::DefaultHashBuilder>($k1.clone(), $k2.clone(), 0u64, 1u64);
        ex_hm_s::<_, _, hashbrown::DefaultHashBuilder>($k1.clone(), $k2.clone(), 0u128, 1u128);
        ex_hm_s::<_, _, hashbrown::DefaultHashBuilder>($k1.clone(), $k2.clone(), CU64::<2>::default(), CU64::<2>::default());
        ex_hm_s::<_, _, hashbrown::DefaultHashBuilder>($k1.clone(), $k2.clone(), CU64::<4>::default(), CU64::<4>::default());
        ex_hm_s::<_, _, hashbrown::DefaultHashBuilder>($k1.clone(), $k2.clone(), CU64::<8>::default(), CU64::<8>::default());
        ex_hm_s::<_, _, hashbrown::DefaultHashBuilder>($k1.clone(), $k2.clone(), Vec::<u8>::new(), Vec::<u8>::new());
        ex_hm_s::<_, _, hashbrown::DefaultHashBuilder>($k1.clone(), $k2.clone(), String::new(), String::new());
        ex_hm_s::<_, _, hashbrown::DefaultHashBuilder>($k1.clone(), $k2.clone(), DU64::<2>::default(), DU64::<2>::default());
        ex_hm_s::<_, _, hashbrown::DefaultHashBuilder>($k1.clone(), $k2.clone(), DU64::<4>::default(), DU64::<4>::default());
        ex_hs_s::<_, hashbrown::DefaultHashBuilder>($k1.clone(), $k2.clone());

        ex_hm_s::<_, _, StdRandomState>($k1.clone(), $k2.clone(), (), ());
        ex_hm_s::<_, _, StdRandomState>($k1.clone(), $k2.clone(), 0u32, 1u32);
        ex_hm_s::<_, _, StdRandomState>($k1.clone(), $k2.clone(), 0u64, 1u64);
        ex_hm_s::<_, _, StdRandomState>($k1.clone(), $k2.clone(), 0u128, 1u128);
        ex_hm_s::<_, _, StdRandomState>($k1.clone(), $k2.clone(), CU64::<2>::default(), CU64::<2>::default());
        ex_hm_s::<_, _, StdRandomState>($k1.clone(), $k2.clone(), CU64::<4>::default(), CU64::<4>::default());
        ex_hm_s::<_, _, StdRandomState>($k1.clone(), $k2.clone(), CU64::<8>::default(), CU64::<8>::default());
        ex_hm_s::<_, _, StdRandomState>($k1.clone(), $k2.clone(), Vec::<u8>::new(), Vec::<u8>::new());
        ex_hm_s::<_, _, StdRandomState>($k1.clone(), $k2.clone(), String::new(), String::new());
        ex_hm_s::<_, _, StdRandomState>($k1.clone(), $k2.clone(), DU64::<2>::default(), DU64::<2>::default());
        ex_hm_s::<_, _, StdRandomState>($k1.clone(), $k2.clone(), DU64::<4>::default(), DU64::<4>::default());
        ex_hs_s::<_, StdRandomState>($k1.clone(), $k2.clone());
    };
}

pub fn run_hb(n: usize) {
    ex_ht::<usize>(n);
    ex_ht::<u32>(n);
    ex_ht::<u64>(n);
    ex_ht::<u128>(n);
    ex_ht::<CU8<20>>(n);
    ex_ht::<CU8<32>>(n);
    ex_ht::<CU32<3>>(n);
    ex_ht::<CU32<5>>(n);
    ex_ht::<CU32<7>>(n);
    ex_ht::<CU64<2>>(n);
    ex_ht::<CU64<3>>(n);
    ex_ht::<CU64<4>>(n);
    ex_ht::<CU64<5>>(n);
    ex_ht::<CU64<6>>(n);
    ex_ht::<CU64<7>>(n);
    ex_ht::<CU64<8>>(n);
    ex_ht::<CU64<10>>(n);
    ex_ht::<CU64<12>>(n);
    ex_ht::<CU64<16>>(n);
    ex_ht::<CU64<24>>(n);
    ex_ht::<CU128<2>>(n);
    ex_ht::<CU128<4>>(n);
    ex_ht::<DU64<1>>(n);
    ex_ht::<DU64<2>>(n);
    ex_ht::<DU64<3>>(n);
    ex_ht::<DU64<4>>(n);
    ex_ht::<DU64<6>>(n);
    ex_ht::<DU64<8>>(n);
    ex_ht::<DU64<12>>(n);
    ex_ht::<String>(n);
    ex_ht::<Vec<u8>>(n);

    sweep_hm!(0u32, 1u32);
    sweep_hm!(0u64, 1u64);
    sweep_hm!(0u128, 1u128);
    sweep_hm!([0u8; 20], [1u8; 20]);
    sweep_hm!([0u8; 32], [1u8; 32]);
    sweep_hm!(String::new(), String::from("a"));
    sweep_hm!((0u64, 0u64), (1u64, 1u64));
}
