// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Row vectors that the risk module collects from its maps (node #115). Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::BTreeMap;
use std::hint::black_box;

mod l1_map;
use l1_map::L1Map;

pub type Address = [u8; 20];
/// Rows of 0x20 bytes: address and amount.
#[inline(never)]
pub fn address_rows(m: &L1Map<Address, u64>) -> Vec<(Address, u64)> {
    m.iter().map(|(a, v)| (*a, *v)).collect()
}
/// Collects the addresses alone (second user of the borrowed iterator).
#[inline(never)]
pub fn addresses(m: &L1Map<Address, u64>) -> Vec<Address> {
    m.iter().map(|(a, _)| *a).collect()
}

fn main() {
    black_box(address_rows as fn(&L1Map<Address, u64>) -> Vec<(Address, u64)>);
    black_box(addresses(black_box(&L1Map::Large(BTreeMap::new()))));
    black_box(<Vec<Address> as Filler>::fill as fn(u64));
}

/// Extra code that only gives a codegen unit weight (build device).
trait Filler { fn fill(x: u64); }
macro_rules! w { ($x:ident: $($i:literal)*) => { $(black_box($x + $i);)* } }
macro_rules! w8 { ($x:ident: $($i:literal)*) => { $(w!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32); black_box($i);)* } }
macro_rules! filler { ($t:ty) => { impl Filler for $t { #[inline(never)] fn fill(x: u64) { w8!(x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32); } } } }
filler!(Vec<Address>);
