//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod rows;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Keep the compared functions reachable without letting LLVM see their arguments.
    black_box(rows::with_value as fn(_, _) -> _);
    black_box(rows::unjailed as fn(_, _) -> _);
    black_box(rows::first_unjailed as fn(_, _) -> _);
    black_box(rows::with_blocks as fn(_, _) -> _);
    black_box(rows::weighted as fn(_, _) -> _);
    black_box(rows::Votes::missing as fn(_, _) -> _);
    black_box(rows::Tracker::heard as fn(_, _));
}
