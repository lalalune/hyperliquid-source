//! Independently authored Rust 1.95.0 reconstruction for node #115 info-api Batch 3.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod lock;
pub mod model;
pub mod reads;
fn main() {
    reads::keep();
}
