#![allow(dead_code, unused_imports)]
//! Users of a hybrid map with 112-byte rows; the vote tracker code is only company for the shared containers.
//! The cfg names choose the users that are compiled (see cases.json).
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
    #[cfg(c_vec)] black_box(discard::<Vec<(u64, Keyed<V>)>> as *const ());
    #[cfg(c_ring)] black_box(discard::<VecDeque<(V, State)>> as *const ());
    #[cfg(c_rows)] black_box(rows::<V, State> as *const ());
}
#[inline(never)]
pub fn next3<'a>(it: &mut btree_map::Iter<'a, Address, [u64; 11]>) -> Option<(&'a Address, &'a [u64; 11])> { black_box(15u8); it.next() }
#[inline(never)]
pub fn keyset2(m: &L1Map<Address, [u64; 11]>, k: &Address) -> bool { black_box(16u8); let s: BTreeSet<Address> = m.keys().copied().collect(); s.contains(k) }
/// The caller of the key collector in a module, and so a unit, of its own.
#[cfg(k_near)]
pub mod near {
    use super::*;
    #[inline(never)]
    pub fn keys_of_rows(m: &L1Map<Address, [u64; 11]>) -> Vec<Address> { black_box(22u8); m.keys().copied().collect() }
}
/// Collector that takes its iterator by value.
#[inline(never)]
pub fn gather<I: Iterator<Item = Address>>(rows: I) -> Vec<Address> { rows.collect() }
#[inline(never)]
pub fn gathered(m: &L1Map<Address, [u64; 11]>) -> Vec<Address> { black_box(23u8); gather(m.keys().copied()) }
#[inline(never)]
pub fn extended(m: &L1Map<Address, [u64; 11]>, out: &mut Vec<Address>) { black_box(24u8); let v: Vec<Address> = m.keys().copied().collect(); out.extend(v) }
#[inline(never)]
pub fn boxed(m: &L1Map<Address, [u64; 11]>) -> Box<[Address]> { black_box(25u8); m.keys().copied().collect() }
/// Zero-sized box: one more weight on the allocation failure branch.
#[inline(never)]
pub fn unit_box() { black_box(Box::new(())); }
#[inline(never)]
pub fn keyvec(m: &L1Map<Address, [u64; 11]>) -> Vec<Address> { black_box(17u8); m.keys().copied().collect() }
#[inline(never)]
pub fn keylen(m: &L1Map<Address, [u64; 11]>) -> usize { black_box(18u8); m.keys().count() }
#[inline(never)]
pub fn walk(m: &L1Map<Address, [u64; 11]>) -> u64 { black_box(19u8); m.iter().map(|(_, v)| v[2]).fold(0, |a, b| a ^ b) }
fn main() {
    #[cfg(k_set2)] black_box(keyset2 as *const ());
    #[cfg(k_next3)] black_box(next3 as *const ());
    #[cfg(k_vec)] black_box(keyvec as *const ());
    #[cfg(k_len)] black_box(keylen as *const ());
    #[cfg(k_walk)] black_box(walk as *const ());
    #[cfg(k_near)] black_box(near::keys_of_rows as *const ());
    #[cfg(k_gather)] black_box(gathered as *const ());
    #[cfg(k_extend)] black_box(extended as *const ());
    #[cfg(k_boxed)] black_box(boxed as *const ());
    #[cfg(k_lib)] black_box(l1::keys_of_rows as *const ());
    #[cfg(k_box)] black_box(unit_box as *const ());
    #[cfg(k_comp)] company::<Digest>();
    #[cfg(k_comp)] company::<Hash>();
    #[cfg(k_prune)] black_box(T::<Digest>::prune as *const ());
    #[cfg(k_prune2)] black_box(T::<Hash>::prune as *const ());
    #[cfg(k_rowsa)] black_box(rows::<Address, Signature> as *const ());
    #[cfg(k_members)] black_box(members as *const ());
    #[cfg(k_gate)] black_box(gate as *const ());
    #[cfg(k_set)] black_box(keyset::<Address, u64> as *const ());
    #[cfg(k_dropset)] black_box(dropset as *const ());
    #[cfg(k_absent)] black_box(absent2 as *const ());
    #[cfg(k_copy)] black_box(copy as *const ());
    #[cfg(k_first)] black_box(first as *const ());
}
