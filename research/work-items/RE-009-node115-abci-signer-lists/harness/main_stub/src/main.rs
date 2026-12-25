#![allow(dead_code, unused_imports)]
//! Roots of the height pruning of the vote trackers, with further users of the shared containers.
//! `lower` and `upper` choose the further users; each gives the inlining of one code band of #115.
use l1::*;
use std::collections::{BTreeMap, BTreeSet};
use std::collections::{btree_map, VecDeque};
use std::hint::black_box;
use base_stub::{IntoIter, L1Map};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type T<V> = RawSignatureTracker<HardQuorum, u64, V, Address, Validator, Signature>;
type State = ValueState<Address, Validator, Signature>;
#[inline(never)]
pub fn gate(fraction: &f64, eligible: &&BTreeSet<Address>, selected: &BTreeSet<Address>) -> bool {
    if *fraction == 0.0 { return true; }
    let hits = selected.iter().map(|&key| usize::from(eligible.contains(&key))).sum::<usize>();
    hits as f64 > *fraction * eligible.len() as f64
}
/// Second consumers of the owned trees, so that their iterators keep more than one user.
#[inline(never)]
pub fn rows<K, V>(map: BTreeMap<K, V>) -> Vec<(K, V)> { map.into_iter().collect() }
#[inline(never)]
pub fn members(set: BTreeSet<Address>) -> Vec<Address> { set.into_iter().collect() }
type Keyed<V> = UniqueKeyState<V, Address, Validator, Signature>;
#[inline(never)]
pub fn keyset<K: Ord + Copy, V>(m: &L1Map<K, V>) -> BTreeSet<K> { black_box(3u8); m.keys().copied().collect() }
#[inline(never)]
pub fn dropset(it: std::collections::btree_set::IntoIter<Address>) { black_box(4u8); for a in it { black_box(a); } }
#[inline(never)]
pub fn absent2(a: &BTreeSet<Address>, b: &BTreeSet<Address>) -> Vec<Address> { black_box(6u8); a.iter().copied().filter(|k| !b.contains(k)).collect() }
#[inline(never)]
pub fn sum(s: &BTreeSet<Address>) -> u64 { black_box(9u8); s.iter().map(|a| a.0[0] as u64).sum() }
#[inline(never)]
pub fn copy(s: &BTreeSet<Address>) -> Vec<Address> { black_box(10u8); s.iter().copied().collect() }
#[inline(never)]
pub fn first(s: &BTreeSet<Address>) -> Option<Address> { black_box(11u8); s.iter().next().copied() }
#[inline(never)]
pub fn discard<T>(value: T) { black_box(1u8); drop(value); }
fn company<V: Ord>() {
    #[cfg(feature = "upper")] black_box(discard::<Vec<(u64, Keyed<V>)>> as *const ());
    #[cfg(feature = "upper")] black_box(discard::<VecDeque<(V, State)>> as *const ());
    #[cfg(feature = "upper")] black_box(rows::<V, State> as *const ());
}
#[inline(never)]
pub fn next3<'a>(it: &mut btree_map::Iter<'a, Address, [u64; 11]>) -> Option<(&'a Address, &'a [u64; 11])> { black_box(15u8); it.next() }
#[inline(never)]
pub fn keyset2(m: &L1Map<Address, [u64; 11]>, k: &Address) -> bool { black_box(16u8); let s: BTreeSet<Address> = m.keys().copied().collect(); s.contains(k) }
fn main() {
    #[cfg(feature = "upper")] black_box(keyset2 as *const ());
    #[cfg(feature = "upper")] black_box(next3 as *const ());
    company::<Digest>();
    company::<Hash>();
    black_box(T::<Digest>::prune as *const ());
    black_box(T::<Hash>::prune as *const ());
    #[cfg(feature = "lower")] black_box(rows::<Address, Signature> as *const ());
    #[cfg(feature = "lower")] black_box(rows::<Validator, Signature> as *const ());
    #[cfg(feature = "upper")] black_box(members as *const ());
    black_box(gate as *const ());
    black_box(keyset::<Address, u64> as *const ());
    #[cfg(feature = "upper")] black_box(dropset as *const ());
    #[cfg(feature = "lower")] black_box(discard::<L1Map<Validator, Signature>> as *const ());
    black_box(absent2 as *const ());
    #[cfg(feature = "lower")] black_box(sum as *const ());
    #[cfg(feature = "upper")] black_box(copy as *const ());
    #[cfg(feature = "upper")] black_box(first as *const ());
}
