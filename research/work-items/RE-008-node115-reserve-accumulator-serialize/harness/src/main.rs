//! Clean-room source for the node 115 MessagePack writer of one reserve accumulator.
#![forbid(unsafe_code)]
mod records;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    records::run();
}
