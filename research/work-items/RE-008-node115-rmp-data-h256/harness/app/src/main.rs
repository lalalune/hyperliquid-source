//! Driver for the response writer. Only built, never run.
use ctx::*;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let r = black_box(Resp::GovernanceProposal(H256::zero()));
    let _ = black_box(named::w(&r));
    let _ = black_box(compact::w(&r));
}
