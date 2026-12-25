//! Compared as compiled text only; never run.
#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(routes::respond as *const ());
    black_box(routes::held as *const ());
}
