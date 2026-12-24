// SPDX-License-Identifier: MIT
//! Keeps the quote alive in a binary with the node's allocator. Compiled, never run.
use fees::types::{Address, Quote, Spot, Tracker};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let preview: fn(&Tracker, Option<f64>, u64, Address, u8) -> Quote = Tracker::preview;
    let settle: for<'a> fn(&Tracker, Spot<'a>) -> Quote = Tracker::settle;
    std::hint::black_box((preview, settle));
}
