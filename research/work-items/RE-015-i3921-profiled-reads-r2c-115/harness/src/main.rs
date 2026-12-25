//! Read closures of the profiled reader-writer lock, node #115.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod lock;
pub mod model;
pub mod reads;
pub mod registry;
fn main() {
    reads::keep();
}
