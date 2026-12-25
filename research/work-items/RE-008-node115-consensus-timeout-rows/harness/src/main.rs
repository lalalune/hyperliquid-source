//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod rows;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Keep the compared functions reachable without letting LLVM see their arguments.
    black_box(rows::of_members as fn(_, _) -> _);
    black_box(rows::u_votes as fn(_));
    black_box(rows::u_rows as fn(_));
    black_box(rows::lowest_round as fn(_, _) -> _);
    black_box(rows::lowest_round_below as fn(_, _, _) -> _);
}
