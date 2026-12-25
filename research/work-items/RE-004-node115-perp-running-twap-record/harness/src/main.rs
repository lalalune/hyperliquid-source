//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod perp_meta;
mod twap;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // keeps the compared function reachable without letting LLVM see its arguments
    std::hint::black_box(twap::running_record as fn(_, _) -> _);
}
