//! Two functions called by the vote_global executors of node #115.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod flags;
pub mod slots;

fn main() {
    flags::anchor();
    slots::anchor();
}
