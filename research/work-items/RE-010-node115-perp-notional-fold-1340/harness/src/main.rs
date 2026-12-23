//! Clean-room rebuild of node 115 0x54413e0 (issue 3919, MIT): one iterator step of the perp notional collection.
use exchange::*;
use l1::err::L1Err;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(notionals_1330 as fn(&Exchange<0x1330>, &[Request]) -> Result<Vec<(usize, u64)>, L1Err>);
}
