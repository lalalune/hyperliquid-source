//! Peer counter of node #115 0x4fabf60 under a parking_lot read lock.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod peers;
fn main() {
    peers::keep();
}
