//! Constructor of node 115's slow ABCI runner (0x5649680): a rayon pool, two threshold maps and the
//! inlined profiled lock constructor. Opaque spans have no inferred contents.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod runner;
pub mod slow;
fn main() {
    slow::keep();
    std::hint::black_box(slow::company as fn(u64, u64) -> u64);
}
