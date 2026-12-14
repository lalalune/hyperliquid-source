//! Skeptic harness: std-only BTreeMap instantiations.
#![forbid(unsafe_code)]
//! Part 1: V = uninhabited ZST std composites ((Infallible, ()) etc.), 12-byte keys, to test whether the
//!         l1::hard_quorum_policy::NoVoter-witnessed FDEs are reproducible over std-only types.
//! Part 2: bulk_push guesses for 0x1cd6200 (K = 8 bytes, V = 12 bytes align 4 with a NonZeroU32 niche).
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::hint::black_box;
use std::num::NonZeroU32;

pub type V1 = (Infallible, ());
pub type V2 = ((), Infallible);
pub type V3 = [Infallible; 10];

#[inline(never)]
pub fn clone_m<K: Clone + Ord, V: Clone>(m: &BTreeMap<K, V>) -> BTreeMap<K, V> {
    m.clone()
}

/// Force out-of-line `Iterator::next` / `next_back` bodies through trait objects.
#[inline(never)]
pub fn dyn_iters<K: Ord + 'static, V: 'static>(m: &'static BTreeMap<K, V>) -> usize {
    let mut n = 0usize;
    let mut a = m.iter();
    let it: &mut dyn Iterator<Item = (&K, &V)> = black_box(&mut a);
    if it.next().is_some() { n += 1; }
    let mut b = m.keys();
    let it: &mut dyn Iterator<Item = &K> = black_box(&mut b);
    if it.next().is_some() { n += 2; }
    let mut c = m.values();
    let it: &mut dyn Iterator<Item = &V> = black_box(&mut c);
    if it.next().is_some() { n += 4; }
    let mut d = m.iter();
    let it: &mut dyn DoubleEndedIterator<Item = (&K, &V)> = black_box(&mut d);
    if it.next_back().is_some() { n += 8; }
    let mut e = m.range::<K, _>(..);
    let it: &mut dyn Iterator<Item = (&K, &V)> = black_box(&mut e);
    if it.next().is_some() { n += 16; }
    n
}

#[inline(never)]
pub fn loops<K: Ord, V>(m: &BTreeMap<K, V>) -> usize {
    let mut n = 0;
    for kv in m.iter() { black_box(kv); n += 1; }
    for k in m.keys() { black_box(k); n += 1; }
    for v in m.values() { black_box(v); n += 1; }
    if let Some(kv) = m.first_key_value() { black_box(kv); }
    if let Some(kv) = m.last_key_value() { black_box(kv); }
    n
}

pub fn part1(sel: usize) -> usize {
    macro_rules! go {
        ($k:ty, $v:ty) => {{
            let m: &'static BTreeMap<$k, $v> = Box::leak(Box::new(BTreeMap::new()));
            let c = clone_m(black_box(m));
            let r = dyn_iters(m) + loops(m) + c.len();
            drop(black_box(c));
            r
        }};
    }
    match sel % 4 {
        0 => go!([u32; 3], V1),
        1 => go!([u8; 12], V1),
        2 => go!([u32; 3], V2),
        _ => go!((u32, u32, u32), V1),
    }
}

pub trait Gen: Sized { fn gen(i: usize) -> Self; }
impl Gen for u32 { #[inline] fn gen(i: usize) -> Self { i as u32 } }
impl Gen for u64 { #[inline] fn gen(i: usize) -> Self { i as u64 } }
impl Gen for i64 { #[inline] fn gen(i: usize) -> Self { i as i64 } }
impl Gen for f32 { #[inline] fn gen(i: usize) -> Self { i as f32 } }
impl Gen for NonZeroU32 { #[inline] fn gen(i: usize) -> Self { NonZeroU32::new(i as u32 | 1).unwrap() } }
impl<const N: usize> Gen for [u8; N] { #[inline] fn gen(i: usize) -> Self { let mut a = [0u8; N]; if N > 0 { a[0] = i as u8; } a } }
impl<const N: usize> Gen for [u32; N] { #[inline] fn gen(i: usize) -> Self { let mut a = [0u32; N]; if N > 0 { a[0] = i as u32; } a } }
impl<A: Gen, B: Gen> Gen for (A, B) { #[inline] fn gen(i: usize) -> Self { (A::gen(i), B::gen(i)) } }
impl<A: Gen, B: Gen, C: Gen> Gen for (A, B, C) { #[inline] fn gen(i: usize) -> Self { (A::gen(i), B::gen(i), C::gen(i)) } }

#[inline(never)]
pub fn collect<K: Gen + Ord, V: Gen>(n: usize) -> usize {
    let v: Vec<(K, V)> = (0..n).map(|i| (K::gen(i), V::gen(i))).collect();
    let m: BTreeMap<K, V> = black_box(v).into_iter().collect();
    let mut acc = 0;
    for (k, v) in m.iter() { black_box((k, v)); acc += 1; }
    drop(m);
    acc
}

pub fn part2(n: usize) -> usize {
    collect::<u64, (NonZeroU32, u32, u32)>(n)
        + collect::<u64, (NonZeroU32, [u8; 8])>(n)
        + collect::<u64, (NonZeroU32, [u32; 2])>(n)
        + collect::<u64, (NonZeroU32, f32, f32)>(n)
        + collect::<i64, (NonZeroU32, u32, u32)>(n)
        + collect::<u64, (u32, u32, NonZeroU32)>(n)
}

pub fn run_all(n: usize) -> usize {
    part4(n) + part3(n) + part1(n) + part1(n + 1) + part1(n + 2) + part1(n + 3) + part2(n)
}

#[inline(never)]
pub fn consume<K: Ord, V>(m: BTreeMap<K, V>) -> usize {
    let mut n = 0;
    for kv in m.into_iter() { black_box(&kv); n += 1; }
    n
}

/// Usage profiles for further uninhabited-V maps (distinct key types so each profile is its own instantiation).
pub fn part3(sel: usize) -> usize {
    match sel % 5 {
        0 => { // clone + drop only
            let m: BTreeMap<[u16; 6], V1> = black_box(BTreeMap::new());
            let c = clone_m(&m); drop(black_box(c)); drop(m); 1 }
        1 => { // array-of-empty-enum value, full profile
            let m: &'static BTreeMap<[i8; 12], V3> = Box::leak(Box::new(BTreeMap::new()));
            let c = clone_m(black_box(m)); let r = dyn_iters(m) + loops(m); drop(black_box(c)); r }
        2 => { // clone + consuming iteration
            let m: BTreeMap<[i32; 3], V1> = black_box(BTreeMap::new());
            let c = clone_m(&m); consume(c) + consume(m) }
        3 => { // array value, clone + drop only
            let m: BTreeMap<[i16; 6], V3> = black_box(BTreeMap::new());
            let c = clone_m(&m); drop(black_box(c)); drop(m); 3 }
        _ => { // array value, clone + consume
            let m: BTreeMap<[char; 3], V3> = black_box(BTreeMap::new());
            let c = clone_m(&m); consume(c) + consume(m) }
    }
}

/// V = core::convert::Infallible itself (an empty enum, like l1::hard_quorum_policy::NoVoter).
pub fn part4(sel: usize) -> usize {
    match sel % 2 {
        0 => { let m: &'static BTreeMap<[u32; 3], Infallible> = Box::leak(Box::new(BTreeMap::new()));
               let c = clone_m(black_box(m)); let r = dyn_iters(m) + loops(m); drop(black_box(c)); r }
        _ => { let m: BTreeMap<[u8; 12], Infallible> = black_box(BTreeMap::new());
               let c = clone_m(&m); consume(c) + consume(m) }
    }
}
