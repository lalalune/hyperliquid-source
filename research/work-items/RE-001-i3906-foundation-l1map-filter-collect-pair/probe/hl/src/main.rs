#![forbid(unsafe_code)]
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(node::collect_low as *const ());
    black_box(node::use_iter as *const ());
}
