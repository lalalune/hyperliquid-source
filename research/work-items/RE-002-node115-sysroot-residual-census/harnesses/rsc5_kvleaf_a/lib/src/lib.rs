#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! kvleaf round 5: BTreeMap/BTreeSet from_iter (vec::IntoIter -> DedupSortedIter -> bulk_push) for K/V solved from #115 node offsets, compare order and niche values, incl. derive-only standin keys (a u64-tag enum with a Result payload, a {u32,u64} struct whose fields rustc reorders, an enum {B, A(bool)}); the cr instances also call BTreeMap::remove on the same K/V so that bulk_steal_left stays out of line as in #115; default codegen-units.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::num::NonZero;
use std::cmp::{Ordering, Reverse};
pub mod standin {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::num::NonZero;
    use std::cmp::{Ordering, Reverse};
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)] pub enum E1 { A(u64), B(Result<u64, u64>), C(u64), D, F(u8) }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)] pub struct S1 { pub a: u32, pub b: u64 }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)] pub enum OB2 { B, A(bool) }
}
use standin::*;
#[inline(never)] pub fn s<K: Ord>(v: Vec<K>) -> usize { let m: BTreeSet<K> = v.into_iter().collect(); let n = m.len(); black_box(&m); n }
#[inline(never)] pub fn sr<K: Ord>(v: Vec<K>, m: &mut BTreeSet<K>, k: &K) -> usize { let x: BTreeSet<K> = v.into_iter().collect(); let n = x.len(); black_box(&x); m.remove(k) as usize + n }
#[inline(never)] pub fn c<K: Ord, V>(v: Vec<(K, V)>) -> usize { let m: BTreeMap<K, V> = v.into_iter().collect(); let n = m.len(); black_box(&m); n }
#[inline(never)] pub fn cr<K: Ord, V>(v: Vec<(K, V)>, m: &mut BTreeMap<K, V>, k: &K) -> usize { let x: BTreeMap<K, V> = v.into_iter().collect(); let n = x.len(); black_box(&x); m.remove(k).is_some() as usize + n }
#[inline(never)] pub fn cl<K: Clone, V: Clone>(m: &BTreeMap<K, V>) -> usize { let x = m.clone(); let n = x.len(); black_box(x); n }
#[inline(never)] pub fn scl<K: Clone>(m: &BTreeSet<K>) -> usize { let x = m.clone(); let n = x.len(); black_box(x); n }
pub fn run_all(n: usize) -> usize {
    let mut acc = n;
    acc += s::<E1>(black_box(Vec::new()));
    acc += sr::<&'static i32>(black_box(Vec::new()), &mut black_box(BTreeSet::new()), black_box(&*Box::leak(Box::new(black_box(None::<&'static i32>)))).as_ref().unwrap());
    acc += s::<(String, bool)>(black_box(Vec::new()));
    acc += cr::<NonZero<u32>, u64>(black_box(Vec::new()), &mut black_box(BTreeMap::new()), black_box(&*Box::leak(Box::new(black_box(None::<NonZero<u32>>)))).as_ref().unwrap());
    acc += cr::<NonZero<u32>, (u64, u64)>(black_box(Vec::new()), &mut black_box(BTreeMap::new()), black_box(&*Box::leak(Box::new(black_box(None::<NonZero<u32>>)))).as_ref().unwrap());
    acc += cr::<S1, u64>(black_box(Vec::new()), &mut black_box(BTreeMap::new()), black_box(&*Box::leak(Box::new(black_box(None::<S1>)))).as_ref().unwrap());
    acc += cr::<u64, (bool, u64, [u8; 79])>(black_box(Vec::new()), &mut black_box(BTreeMap::new()), black_box(&*Box::leak(Box::new(black_box(None::<u64>)))).as_ref().unwrap());
    acc += cr::<u64, NonZero<u64>>(black_box(Vec::new()), &mut black_box(BTreeMap::new()), black_box(&*Box::leak(Box::new(black_box(None::<u64>)))).as_ref().unwrap());
    acc += cr::<u64, Option<[u32; 15]>>(black_box(Vec::new()), &mut black_box(BTreeMap::new()), black_box(&*Box::leak(Box::new(black_box(None::<u64>)))).as_ref().unwrap());
    acc += cr::<[u8; 20], (u64, u64)>(black_box(Vec::new()), &mut black_box(BTreeMap::new()), black_box(&*Box::leak(Box::new(black_box(None::<[u8; 20]>)))).as_ref().unwrap());
    acc += cr::<[u8; 20], ([u8; 20], u32, bool)>(black_box(Vec::new()), &mut black_box(BTreeMap::new()), black_box(&*Box::leak(Box::new(black_box(None::<[u8; 20]>)))).as_ref().unwrap());
    acc += c::<OB2, Vec<u64>>(black_box(Vec::new()));
    acc += c::<S1, u64>(black_box(Vec::new()));
    acc += c::<u32, Option<[u64; 5]>>(black_box(Vec::new()));
    acc += c::<u32, Vec<(u64, u64)>>(black_box(Vec::new()));
    acc += c::<u64, (bool, u64, [u8; 79])>(black_box(Vec::new()));
    acc += c::<u64, Option<Option<[u64; 11]>>>(black_box(Vec::new()));
    acc += c::<u64, Option<Option<[u64; 9]>>>(black_box(Vec::new()));
    acc += c::<u64, Option<[u32; 15]>>(black_box(Vec::new()));
    acc += c::<u64, Option<[u64; 2]>>(black_box(Vec::new()));
    acc += c::<u64, Option<[u64; 21]>>(black_box(Vec::new()));
    acc += c::<u64, Option<[u64; 3]>>(black_box(Vec::new()));
    acc += c::<u64, Option<[u64; 5]>>(black_box(Vec::new()));
    acc += c::<[u8; 20], Option<Option<[u8; 20]>>>(black_box(Vec::new()));
    acc += c::<[u8; 20], Option<[u64; 12]>>(black_box(Vec::new()));
    acc += c::<[u8; 20], Option<[u64; 6]>>(black_box(Vec::new()));
    acc += c::<[u8; 20], Result<Option<u64>, u64>>(black_box(Vec::new()));
    acc += c::<[u8; 20], Result<[u32; 15], u64>>(black_box(Vec::new()));
    acc += c::<[u8; 20], ([u32; 3], Option<[u8; 20]>)>(black_box(Vec::new()));
    acc += c::<[u8; 20], ([u8; 20], u32, bool)>(black_box(Vec::new()));
    acc
}
