// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Driver: links the rebuilt function. Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(spot::caller as fn(Vec<spot::Row>, qtys::Wei, qtys::Wei, f64) -> usize);
}
