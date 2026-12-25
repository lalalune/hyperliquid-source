//! Keeps the probe functions. It is compiled, never run.
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(rec::clone_map as *const ());
    black_box(rec::clone_deque as *const ());
    black_box(rec::project as *const ());
}
