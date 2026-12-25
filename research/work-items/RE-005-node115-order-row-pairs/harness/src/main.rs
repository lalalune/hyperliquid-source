//! Copies of pairs of order rows.
#![allow(dead_code)]
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod rows;

fn main() {
    black_box((rows::singles as fn(_) -> _, rows::doubles as fn(_) -> _));
}
