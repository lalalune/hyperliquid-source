//! Keeps the oracle rows.

mod kinds;

use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let _ = black_box(kinds::rows(black_box(&3)));
}
