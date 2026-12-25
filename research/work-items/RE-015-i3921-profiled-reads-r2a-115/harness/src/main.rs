//! Read closures of the profiled reader-writer lock, node #115. One compared body per address.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod lock;
pub mod model;
pub mod portfolio;
pub mod reads;
fn main() {
    reads::keep();
}
