//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod delay;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Keep the compared functions reachable without letting LLVM see their arguments.
    black_box(delay::delay as fn(_, _) -> _);
    black_box(delay::u_rows as fn(_));
}
