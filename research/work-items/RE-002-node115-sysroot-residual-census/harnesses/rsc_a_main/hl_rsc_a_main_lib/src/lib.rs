//! Std-only BTreeMap instantiations for partition A candidates (key/value types are std types only).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::hint::black_box;
use std::num::NonZeroU64;

pub trait Gen: Sized {
    fn gen(i: usize) -> Self;
}
static ONE: u64 = 1;
static BYTES: [u8; 4] = [1, 2, 3, 4];
impl Gen for u8 { #[inline] fn gen(i: usize) -> Self { i as u8 } }
impl Gen for bool { #[inline] fn gen(i: usize) -> Self { i & 1 == 1 } }
impl Gen for u32 { #[inline] fn gen(i: usize) -> Self { i as u32 } }
impl Gen for u64 { #[inline] fn gen(i: usize) -> Self { i as u64 } }
impl Gen for f64 { #[inline] fn gen(i: usize) -> Self { i as f64 } }
impl Gen for NonZeroU64 { #[inline] fn gen(i: usize) -> Self { NonZeroU64::new(i as u64 | 1).unwrap() } }
impl Gen for &'static str { #[inline] fn gen(i: usize) -> Self { if i & 1 == 0 { "a" } else { "bc" } } }
impl Gen for &'static [u8] { #[inline] fn gen(i: usize) -> Self { &BYTES[..i % 4] } }
impl Gen for &'static u64 { #[inline] fn gen(_: usize) -> Self { &ONE } }
impl Gen for String { #[inline] fn gen(i: usize) -> Self { i.to_string() } }
impl Gen for Vec<u8> { #[inline] fn gen(i: usize) -> Self { vec![i as u8] } }
impl<const N: usize> Gen for [u8; N] { #[inline] fn gen(i: usize) -> Self { let mut a = [0u8; N]; if N > 0 { a[0] = i as u8; } a } }
impl<const N: usize> Gen for [u32; N] { #[inline] fn gen(i: usize) -> Self { let mut a = [0u32; N]; if N > 0 { a[0] = i as u32; } a } }
impl<const N: usize> Gen for [u64; N] { #[inline] fn gen(i: usize) -> Self { let mut a = [0u64; N]; if N > 0 { a[0] = i as u64; } a } }
impl<A: Gen, B: Gen> Gen for (A, B) { #[inline] fn gen(i: usize) -> Self { (A::gen(i), B::gen(i)) } }
impl<A: Gen, B: Gen, C: Gen> Gen for (A, B, C) { #[inline] fn gen(i: usize) -> Self { (A::gen(i), B::gen(i), C::gen(i)) } }
impl<A: Gen, B: Gen, C: Gen, D: Gen> Gen for (A, B, C, D) { #[inline] fn gen(i: usize) -> Self { (A::gen(i), B::gen(i), C::gen(i), D::gen(i)) } }

/// from_iter / collect (bulk_push + DedupSortedIter), iteration, drop.
#[inline(never)]
pub fn collect<K: Gen + Ord, V: Gen>(n: usize) -> usize {
    let v: Vec<(K, V)> = (0..n).map(|i| (K::gen(i), V::gen(i))).collect();
    let m: BTreeMap<K, V> = black_box(v).into_iter().collect();
    let mut acc = 0;
    for (k, v) in m.iter() {
        black_box((k, v));
        acc += 1;
    }
    drop(m);
    acc
}

/// insert, clone (clone_subtree), drop.
#[inline(never)]
pub fn clone<K: Gen + Ord, V: Gen + Clone>(n: usize) -> usize
where K: Clone {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    for i in 0..n {
        m.insert(K::gen(i), V::gen(i));
    }
    let c = black_box(m.clone());
    let acc = c.len();
    drop(c);
    drop(m);
    acc
}

type S = &'static str;
type Sl = &'static [u8];
type Ru = &'static u64;
type Nz = NonZeroU64;

pub fn run_all(n: usize) -> usize {
    let mut acc = 0usize;
    // A: K 20 bytes, V 24 bytes non-null first word, no drop (0x1cd2aa0 bulk_push + 0x2669ad0).
    acc = acc.wrapping_add(collect::<[u8; 20], (S, u64)>(black_box(n)));
    acc = acc.wrapping_add(collect::<[u8; 20], (u64, S)>(black_box(n)));
    acc = acc.wrapping_add(collect::<[u8; 20], (Ru, u64, u64)>(black_box(n)));
    acc = acc.wrapping_add(collect::<[u8; 20], (u64, u64, Ru)>(black_box(n)));
    acc = acc.wrapping_add(collect::<[u8; 20], (Nz, u64, u64)>(black_box(n)));
    acc = acc.wrapping_add(collect::<[u8; 20], (Sl, u64)>(black_box(n)));
    acc = acc.wrapping_add(collect::<[u32; 5], (S, u64)>(black_box(n)));
    acc = acc.wrapping_add(collect::<[u32; 5], (u64, S)>(black_box(n)));
    acc = acc.wrapping_add(collect::<[u32; 5], (Ru, u64, u64)>(black_box(n)));
    acc = acc.wrapping_add(collect::<[u32; 5], (u64, u64, Ru)>(black_box(n)));
    acc = acc.wrapping_add(collect::<[u32; 5], (Nz, u64, u64)>(black_box(n)));
    acc = acc.wrapping_add(collect::<[u32; 5], (Sl, u64)>(black_box(n)));
    // B: 32-byte + 8-byte Copy key/value clone_subtree (0x2465020 family, leaf 0x1c8).
    acc = acc.wrapping_add(clone::<[u64; 4], u64>(black_box(n)));
    acc = acc.wrapping_add(clone::<[u64; 4], (u32, u32)>(black_box(n)));
    acc = acc.wrapping_add(clone::<[u64; 4], f64>(black_box(n)));
    acc = acc.wrapping_add(clone::<(u64, u64, u64, u64), u64>(black_box(n)));
    acc = acc.wrapping_add(clone::<(u64, u64, u64, u64), (u32, u32)>(black_box(n)));
    acc = acc.wrapping_add(clone::<(u64, u64, u64, u64), f64>(black_box(n)));
    acc = acc.wrapping_add(clone::<u64, [u64; 4]>(black_box(n)));
    acc = acc.wrapping_add(clone::<u64, (u64, u64, u64, u64)>(black_box(n)));
    // C: (String, byte) key, String value clone_subtree (0x5211240 / 0x3928610, leaf 0x278).
    acc = acc.wrapping_add(clone::<(String, bool), String>(black_box(n)));
    acc = acc.wrapping_add(clone::<(String, u8), String>(black_box(n)));
    acc = acc.wrapping_add(clone::<(String, bool), Vec<u8>>(black_box(n)));
    acc = acc.wrapping_add(clone::<(Vec<u8>, bool), String>(black_box(n)));
    acc = acc.wrapping_add(run_debug(black_box(n)));
    acc = acc.wrapping_add(run_b2(black_box(n)));
    acc
}

// D: Debug for BTreeMap with SocketAddr / String keys and values (0x2e95d80, navigate.rs + fmt/builders.rs).
#[inline(never)]
pub fn debug_map<K: Gen + Ord + std::fmt::Debug, V: Gen + std::fmt::Debug>(n: usize) -> usize {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    for i in 0..n {
        m.insert(K::gen(i), V::gen(i));
    }
    let s = format!("{:?}", black_box(&m));
    let s2 = format!("{:#?}", black_box(&m));
    s.len() + s2.len()
}
impl Gen for std::net::SocketAddr {
    #[inline]
    fn gen(i: usize) -> Self { std::net::SocketAddr::from(([127, 0, 0, 1], i as u16)) }
}
pub fn run_debug(n: usize) -> usize {
    let mut acc = 0usize;
    acc = acc.wrapping_add(debug_map::<std::net::SocketAddr, String>(black_box(n)));
    acc = acc.wrapping_add(debug_map::<String, std::net::SocketAddr>(black_box(n)));
    acc
}

/// insert, clone, consume both maps by value (IntoIter::next + IntoIter drop keep dying_next out of line), drop.
#[inline(never)]
pub fn clone_consume<K: Gen + Ord + Clone, V: Gen + Clone>(n: usize) -> usize {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    for i in 0..n {
        m.insert(K::gen(i), V::gen(i));
    }
    let c = black_box(m.clone());
    let mut acc = 0;
    for (k, v) in c {
        black_box((&k, &v));
        acc += 1;
    }
    let mut it = m.into_iter();
    if let Some(x) = it.next() {
        black_box(&x);
    }
    drop(it);
    acc
}
/// as clone, but the map is also dropped through a second, distinct owner path.
#[inline(never)]
pub fn clone_drop2<K: Gen + Ord + Clone, V: Gen + Clone>(n: usize) -> usize {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    for i in 0..n {
        m.insert(K::gen(i), V::gen(i));
    }
    let c = black_box(m.clone());
    let acc = c.len();
    let v = vec![c, m];
    drop(black_box(v));
    acc
}
pub fn run_b2(n: usize) -> usize {
    let mut acc = 0usize;
    acc = acc.wrapping_add(clone_consume::<[u64; 4], u64>(black_box(n)));
    acc = acc.wrapping_add(clone_consume::<(u64, u64, u64, u64), u64>(black_box(n)));
    acc = acc.wrapping_add(clone_consume::<[u64; 4], (u32, u32)>(black_box(n)));
    acc = acc.wrapping_add(clone_consume::<u64, [u64; 4]>(black_box(n)));
    acc = acc.wrapping_add(clone_drop2::<[u8; 32], [u8; 8]>(black_box(n)));
    acc = acc.wrapping_add(clone_drop2::<(u64, u64, u64, u64), u64>(black_box(n)));
    acc = acc.wrapping_add(clone_drop2::<[u64; 4], u64>(black_box(n)));
    acc = acc.wrapping_add(clone_drop2::<[u64; 4], (u32, u32)>(black_box(n)));
    acc = acc.wrapping_add(run_b3(black_box(n)));
    acc
}

/// Same key/value types as the masked-equal clone_subtree of 0x2465020, under the consuming profile
/// (separate newtype-free instantiations would merge, so each profile gets a distinct value tuple order).
pub fn run_b3(n: usize) -> usize {
    let mut acc = 0usize;
    acc = acc.wrapping_add(clone_consume::<u64, (u64, u64, u64, u64)>(black_box(n)));
    acc = acc.wrapping_add(clone_drop2::<i64, (u64, u64, u64, u64)>(black_box(n)));
    acc = acc.wrapping_add(clone::<u32, (u64, u64, u64, u64)>(black_box(n)));
    acc = acc.wrapping_add(clone_consume::<u32, (u64, u64, u64, u64)>(black_box(n)));
    acc
}
impl Gen for i64 { #[inline] fn gen(i: usize) -> Self { i as i64 } }
