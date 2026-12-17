#![forbid(unsafe_code)]
#![allow(dead_code)]
//! im_large lane probe: crate-owned indexmap functions that inline `IndexMap::get`
//! (the map.rs `get` bounds-check Location is the only vendored Location of the lane):
//! `<IndexMap as PartialEq>::eq`, `<IndexMap as Index<&Q>>::index`, `IndexMut`,
//! `get_full`, `get_key_value`, `get_mut`, `IndexSet` relations, over harness types whose
//! layouts were chosen from the lane disassembly (20-byte byte-array keys, 48-byte buckets,
//! std `RandomState` / foldhash builders). Labels name these harness types only.

use core::hint::black_box;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash};

use indexmap::{IndexMap, IndexSet};

/// 20-byte key (byte array, align 1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, PartialOrd, Ord)]
pub struct A20(pub [u8; 20]);

/// Word-sized payloads.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct W<const N: usize>(pub [u64; N]);

/// Owned payload.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct S2(pub String, pub u64);

#[inline(never)]
fn build<K, V, S>(x: &[u8], mk: impl Fn(u8) -> (K, V)) -> IndexMap<K, V, S>
where
    K: Hash + Eq,
    S: BuildHasher + Default,
{
    let mut m = IndexMap::with_hasher(S::default());
    for b in x {
        let (k, v) = mk(*b);
        m.insert(k, v);
    }
    m
}

#[inline(never)]
fn ops<K, V, S>(a: &IndexMap<K, V, S>, b: &IndexMap<K, V, S>, k: &K) -> usize
where
    K: Hash + Eq,
    V: PartialEq,
    S: BuildHasher,
{
    let mut n = 0usize;
    n += black_box(a == b) as usize;
    n += black_box(a.get_full(k)).map(|t| t.0).unwrap_or(0);
    n += black_box(a.get_key_value(k)).is_some() as usize;
    n += black_box(a.contains_key(k)) as usize;
    if a.contains_key(k) {
        n += black_box(&a[k]) as *const V as usize & 1;
    }
    n
}

#[inline(never)]
fn ops_mut<K, V, S>(a: &mut IndexMap<K, V, S>, k: &K) -> usize
where
    K: Hash + Eq,
    S: BuildHasher,
{
    let mut n = 0usize;
    if let Some(v) = a.get_mut(k) {
        n += black_box(v) as *mut V as usize & 1;
    }
    if let Some((i, _, v)) = a.get_full_mut(k) {
        n += i + (black_box(v) as *mut V as usize & 1);
    }
    if a.contains_key(k) {
        n += black_box(&mut a[k]) as *mut V as usize & 1;
    }
    n
}

#[inline(never)]
fn set_ops<T, S>(a: &IndexSet<T, S>, b: &IndexSet<T, S>, t: &T) -> usize
where
    T: Hash + Eq,
    S: BuildHasher,
{
    black_box(a == b) as usize
        + black_box(a.is_subset(b)) as usize
        + black_box(a.is_disjoint(b)) as usize
        + black_box(a.get(t)).is_some() as usize
        + black_box(a.get_full(t)).map(|x| x.0).unwrap_or(0)
}

fn run_kv<K, V, S>(x: &[u8], mk: impl Fn(u8) -> (K, V) + Copy) -> usize
where
    K: Hash + Eq + Clone,
    V: PartialEq,
    S: BuildHasher + Default,
{
    let mut a: IndexMap<K, V, S> = build(x, mk);
    let b: IndexMap<K, V, S> = build(&x[x.len() / 2..], mk);
    let k = mk(x.first().copied().unwrap_or(0)).0;
    ops(&a, &b, &k) + ops_mut(&mut a, &k)
}

fn run_set<T, S>(x: &[u8], mk: impl Fn(u8) -> T + Copy) -> usize
where
    T: Hash + Eq,
    S: BuildHasher + Default,
{
    let mut a: IndexSet<T, S> = IndexSet::with_hasher(S::default());
    let mut b: IndexSet<T, S> = IndexSet::with_hasher(S::default());
    for (i, v) in x.iter().enumerate() {
        a.insert(mk(*v));
        if i % 2 == 0 {
            b.insert(mk(*v));
        }
    }
    let t = mk(x.first().copied().unwrap_or(0));
    set_ops(&a, &b, &t)
}

fn a20(b: u8) -> A20 {
    A20([b; 20])
}

type Fd = foldhash::fast::RandomState;

#[inline(never)]
pub fn run_all(x: &[u8]) -> usize {
    let mut n = 0;
    n += run_kv::<A20, A20, RandomState>(x, |b| (a20(b), a20(b ^ 1)));
    n += run_kv::<A20, u64, RandomState>(x, |b| (a20(b), b as u64));
    n += run_kv::<A20, W<2>, RandomState>(x, |b| (a20(b), W([b as u64; 2])));
    n += run_kv::<A20, S2, RandomState>(x, |b| (a20(b), S2(String::from("x"), b as u64)));
    n += run_kv::<u64, W<1>, RandomState>(x, |b| (b as u64, W([b as u64])));
    n += run_kv::<u64, A20, RandomState>(x, |b| (b as u64, a20(b)));
    n += run_kv::<String, u64, RandomState>(x, |b| (String::from(b as char), b as u64));
    n += run_kv::<A20, A20, Fd>(x, |b| (a20(b), a20(b ^ 1)));
    n += run_kv::<u64, W<1>, Fd>(x, |b| (b as u64, W([b as u64])));
    n += run_kv::<String, u64, Fd>(x, |b| (String::from(b as char), b as u64));
    n += run_set::<A20, RandomState>(x, a20);
    n += run_set::<u64, RandomState>(x, |b| b as u64);
    n += run_set::<String, RandomState>(x, |b| String::from(b as char));
    black_box(n)
}
