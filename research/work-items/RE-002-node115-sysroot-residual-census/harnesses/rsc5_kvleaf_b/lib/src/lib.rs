#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! kvleaf round 5 (b): BTreeMap from_iter (vec::IntoIter -> DedupSortedIter -> bulk_push) for K/V whose #115 bulk_push keeps BalancingContext::bulk_steal_left inlined, so they must not share a crate with a BTreeMap::remove on the same K/V (rsc5_kvleaf_a holds the remove variants), plus a [u8; 20]-keyed String-tuple map whose BTreeMap::remove keeps bulk_steal_left out of line; includes one derive-only standin key (a {u32,u64} struct whose fields rustc reorders); default codegen-units.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::num::NonZero;
use std::cmp::{Ordering, Reverse};
pub mod standin {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::num::NonZero;
    use std::cmp::{Ordering, Reverse};
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)] pub struct S1 { pub a: u32, pub b: u64 }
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
    acc += cr::<[u8; 20], (((((((((((String,),),),),),),),),),), String, [u64; 5])>(black_box(Vec::new()), &mut black_box(BTreeMap::new()), black_box(&*Box::leak(Box::new(black_box(None::<[u8; 20]>)))).as_ref().unwrap());
    acc += c::<u64, (bool, u64, [u8; 79])>(black_box(Vec::new()));
    acc += c::<S1, u64>(black_box(Vec::new()));
    acc += c::<[u8; 20], ([u8; 20], u32, bool)>(black_box(Vec::new()));
    acc += c::<u64, Option<[u32; 15]>>(black_box(Vec::new()));
    acc
}
