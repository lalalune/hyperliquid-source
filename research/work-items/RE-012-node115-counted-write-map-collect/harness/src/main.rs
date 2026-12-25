//! A counted write and a map collection under the profiled reader-writer lock, node #115.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod counted;
pub mod l1map;
pub mod l1reads;
pub mod lock;
fn main() {
    counted::keep();
    l1reads::keep();
}
