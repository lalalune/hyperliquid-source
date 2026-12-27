//! Contract code read under the profiled reader-writer lock, node #115 0x2a4c480.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod lock;
pub mod model;
pub mod reads;
fn main() {
    std::hint::black_box(reads::code as *const ());
}
