// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Row vectors that the risk module collects from its maps (node #115). Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;

mod l1_map;
use l1_map::L1Map;

pub type Address = [u8; 20];
/// Rows of 0x20 bytes: address and amount.
#[inline(never)]
pub fn address_rows(m: &L1Map<Address, u64>) -> Vec<(Address, u64)> {
    m.iter().map(|(a, v)| (*a, *v)).collect()
}
fn main() {
    black_box(address_rows as fn(&L1Map<Address, u64>) -> Vec<(Address, u64)>);
}
