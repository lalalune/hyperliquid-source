//! Used only to instantiate the actual transfer key collector.
#![forbid(unsafe_code)]
use std::hint::black_box;
use up::{AdmissionKey, Selection};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
include!("keys.rs");

// Force the local small-sort helper used by collect. This separate
// instantiation is outside the compared functions.
#[inline(never)]
fn order(keys: &mut [AdmissionKey]) {
    keys.sort_unstable()
}

fn main() {
    black_box(order as *const ());
    black_box(keys as *const ());
    let _ = black_box(keys(0, Some(0), Some(0)));
    let _ = black_box(keys(1, None, None));
}
