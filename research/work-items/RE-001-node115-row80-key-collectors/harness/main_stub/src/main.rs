#![allow(dead_code, unused_imports)]
//! Collectors over a hybrid map with 104-byte rows (20-byte key, 80-byte value).
//! The cfg names choose the users that are compiled (see cases.json).
use base_stub::L1Map;
use std::collections::{btree_map, BTreeMap, BTreeSet};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
pub type Row = [u64; 10];
fn read(row: &Row) -> u64 { row[0] }
/// Spellings of the same collector.
pub struct Power { pub user: Address, pub n: u64 }
#[inline]
fn pairs(m: &L1Map<Address, Row>) -> impl Iterator<Item = (&Address, &Row)> { m.iter().map(|(k, v)| (k, v)) }
#[inline]
fn nums(m: &L1Map<Address, Row>) -> impl Iterator<Item = (&Address, u64)> { m.iter().map(|(k, v)| (k, v[0])) }
#[inline(always)]
fn collected(m: &L1Map<Address, Row>) -> Vec<(Address, u64)> {
    #[cfg(s_two)] return m.iter().map(|(k, v)| (k, &v[0])).map(|(k, p)| (*k, *p)).collect();
    #[cfg(all(s_fn, not(any(s_two))))] return m.iter().map(|(k, v)| (*k, read(v))).collect();
    #[cfg(all(s_flip, not(any(s_two,s_fn))))] return m.iter().map(|(k, v)| (v[0], k)).map(|(p, k)| (*k, p)).collect();
    #[cfg(all(s_ref, not(any(s_two,s_fn,s_flip))))] return m.iter().map(|r| (*r.0, r.1[0])).collect();
    #[cfg(all(s_pairs, not(any(s_two,s_fn,s_flip,s_ref))))] return pairs(m).map(|(k, v)| (*k, v[0])).collect();
    #[cfg(all(s_nums, not(any(s_two,s_fn,s_flip,s_ref,s_pairs))))] return nums(m).map(|(k, p)| (*k, p)).collect();
    #[cfg(all(s_three, not(any(s_two,s_fn,s_flip,s_ref,s_pairs,s_nums))))] return m.iter().map(|(k, v)| (k, v)).map(|(k, v)| (k, &v[0])).map(|(k, p)| (*k, *p)).collect();
    #[cfg(all(s_keep, not(any(s_two,s_fn,s_flip,s_ref,s_pairs,s_nums,s_three))))] return m.iter().map(|(k, v)| (*k, *v)).map(|(k, v)| (k, v[0])).collect();
    #[cfg(not(any(s_two,s_fn,s_flip,s_ref,s_pairs,s_nums,s_three,s_keep)))] return m.iter().map(|(k, v)| (*k, v[0])).collect();
}
/// The caller of the collector in a module, and so a unit, of its own.
#[cfg(k_near)]
pub mod near {
    use super::*;
    #[inline(never)]
    pub fn powers(m: &L1Map<Address, Row>) -> Vec<(Address, u64)> { black_box(22u8); collected(m) }
}
#[inline(never)]
pub fn powers(m: &L1Map<Address, Row>) -> Vec<(Address, u64)> { collected(m) }
#[inline(never)]
pub fn next3<'a>(it: &mut btree_map::Iter<'a, Address, Row>) -> Option<(&'a Address, &'a Row)> { black_box(15u8); it.next() }
#[inline(never)]
pub fn keyset2(m: &L1Map<Address, Row>, k: &Address) -> bool { black_box(16u8); let s: BTreeSet<Address> = m.iter().map(|(k, _)| *k).collect(); s.contains(k) }
#[inline(never)]
pub fn copy(s: &BTreeSet<Address>) -> Vec<Address> { black_box(10u8); s.iter().copied().collect() }
#[inline(never)]
pub fn unit_box() { black_box(Box::new(())); }
#[inline(never)]
pub fn keyvec(m: &L1Map<Address, Row>) -> Vec<Address> { black_box(17u8); m.iter().map(|(k, _)| k).copied().collect() }
#[inline(never)]
pub fn refs(m: &L1Map<Address, Row>) -> Vec<(&Address, &Row)> { black_box(26u8); m.iter().collect() }
#[inline(never)]
pub fn pmap(m: &L1Map<Address, Row>) -> BTreeMap<Address, u64> { black_box(27u8); m.iter().map(|(k, v)| (*k, v[0])).collect() }
#[inline(never)]
pub fn total(m: &L1Map<Address, Row>) -> u64 { black_box(19u8); m.iter().map(|(_, v)| v[0]).sum() }
#[inline(never)]
pub fn dropvec(v: Vec<(Address, u64)>) { black_box(28u8); drop(v) }
#[inline(never)]
pub fn grow(v: &mut Vec<(Address, u64)>, x: (Address, u64)) { black_box(29u8); v.push(x) }
#[inline(never)]
pub fn rest(m: &L1Map<Address, Row>, out: &mut Vec<(Address, u64)>) { black_box(30u8); out.extend(m.iter().map(|(k, v)| (*k, v[1]))) }
#[inline(never)]
pub fn many(m: &L1Map<Address, Row>) -> Vec<(Address, u64)> { black_box(31u8); m.iter().map(|(k, v)| (*k, v[2])).collect() }
#[inline(never)]
pub fn vals(m: &L1Map<Address, Row>) -> Vec<Row> { black_box(33u8); m.iter().map(|(_, v)| *v).collect() }
#[inline(never)]
pub fn some(m: &L1Map<Address, Row>) -> Vec<(Address, u64)> { black_box(34u8); m.iter().filter(|(_, v)| v[1] > 3).map(|(k, v)| (*k, v[0])).collect() }
#[inline(never)]
pub fn wide(m: &L1Map<Address, [u64; 11]>) -> Vec<Address> { black_box(35u8); m.iter().map(|(k, _)| k).copied().collect() }
#[inline(never)]
pub fn step<'a>(it: &mut base_stub::Iter<'a, Address, Row>) -> Option<(&'a Address, &'a Row)> { black_box(36u8); it.next() }
#[inline(never)]
pub fn dropmap(m: L1Map<Address, Row>) { black_box(32u8); drop(m) }
fn main() {
    #[cfg(k_vals)] black_box(vals as *const ());
    #[cfg(k_some)] black_box(some as *const ());
    #[cfg(k_wide)] black_box(wide as *const ());
    #[cfg(k_step)] black_box(step as *const ());
    #[cfg(k_dropvec)] black_box(dropvec as *const ());
    #[cfg(k_grow)] black_box(grow as *const ());
    #[cfg(k_rest)] black_box(rest as *const ());
    #[cfg(k_many)] black_box(many as *const ());
    #[cfg(k_dropmap)] black_box(dropmap as *const ());
    #[cfg(k_near)] black_box(near::powers as *const ());
    #[cfg(k_root)] black_box(powers as *const ());
    #[cfg(k_set2)] black_box(keyset2 as *const ());
    #[cfg(k_next3)] black_box(next3 as *const ());
    #[cfg(k_vec)] black_box(keyvec as *const ());
    #[cfg(k_refs)] black_box(refs as *const ());
    #[cfg(k_pmap)] black_box(pmap as *const ());
    #[cfg(k_total)] black_box(total as *const ());
    #[cfg(k_box)] black_box(unit_box as *const ());
    #[cfg(k_copy)] black_box(copy as *const ());
}
