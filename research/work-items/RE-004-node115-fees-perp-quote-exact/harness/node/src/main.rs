// SPDX-License-Identifier: MIT
//! Keeps the quote alive in a binary with the node's allocator. Compiled, never run.
use fees::types::{Request, Tracker};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let quote: fn(&Tracker, &Request) -> fees::types::Quote = Tracker::perp_quote;
    std::hint::black_box(quote);
}
