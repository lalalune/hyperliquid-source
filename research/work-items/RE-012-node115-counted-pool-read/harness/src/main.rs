//! Counted read closure of the profiled reader-writer lock whose operation runs on a rayon pool, node #115.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod lock;
pub mod model;
pub mod reads;
fn main() {
    reads::keep();
}
