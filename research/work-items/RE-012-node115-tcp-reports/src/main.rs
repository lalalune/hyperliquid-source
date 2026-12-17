//! Retain both #115 TCP registry first-use paths without running them.
use net_utils::tcp::asynchronous::{Stream, enable_reports};
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(Stream::<()>::new as *const ());
    black_box(enable_reports as *const ());
}
