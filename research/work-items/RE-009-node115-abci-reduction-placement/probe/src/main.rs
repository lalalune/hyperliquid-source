#![forbid(unsafe_code)]
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(std::ptr::drop_in_place::<ReductionNode> as unsafe fn(*mut ReductionNode));
    black_box(std::ptr::drop_in_place::<ReductionRow> as unsafe fn(*mut ReductionRow));
}
