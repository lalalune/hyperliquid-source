//! Keep the decoder reachable without reading input.
use model::*;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    retain();
    black_box((load as *const (),));
}
