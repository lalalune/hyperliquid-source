//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code, unused_macros, unused_imports, unexpected_cfgs)]
mod entry;
mod filler;
mod pool;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Keep the compared functions reachable without letting LLVM see their arguments.
    std::hint::black_box(pool::Mempool::commit as fn(_, _, _));
    std::hint::black_box(filler::run as fn(_));
    pool::keep();
}
