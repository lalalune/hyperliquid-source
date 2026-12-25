#![allow(dead_code)]
//! Roots. `Tracker::prune` holds the expression of interest; `copy` is a build device (see README).
use std::collections::BTreeSet;
use std::hint::black_box;
use l1::*;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn copy(s: &BTreeSet<Address>) -> Vec<Address> {
    black_box(10u8);
    s.iter().copied().collect()
}

fn main() {
    black_box(Tracker::<Hard, u64, Hash, Address, Validator, Signature>::prune as *const ());
    #[cfg(feature = "copy")]
    black_box(copy as *const ());
}
