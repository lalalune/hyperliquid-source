#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! kvleaf round 5 (c): a single BTreeMap<u64, Result<((Option<u64>, ([u64; 4], Vec<u64>), ([u64; 2], Option<Vec<[u8; 32]>>), [u64; 11]), [u64; 2]), (Option<u64>, ...)>> from_iter (vec::IntoIter -> DedupSortedIter -> bulk_push), kept alone in its crate because sharing a crate with other instantiations changes the out-of-line DedupSortedIter::next body that #115's bulk_push calls; default codegen-units.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::num::NonZero;
use std::cmp::{Ordering, Reverse};
pub mod standin {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::num::NonZero;
    use std::cmp::{Ordering, Reverse};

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
    acc += c::<u64, Result<((Option<u64>, ([u64; 4], Vec<u64>), ([u64; 2], Option<Vec<[u8; 32]>>), [u64; 11]), [u64; 2]), (Option<u64>, ([u64; 4], Vec<u64>), ([u64; 2], Option<Vec<[u8; 32]>>), [u64; 11])>>(black_box(Vec::new()));
    acc
}
