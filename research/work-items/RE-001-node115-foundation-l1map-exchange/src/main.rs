//! One use of `L1Map::entry` that reads an occupied value before it writes it. `u64` is a layout stand-in.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod l1_map;
use l1_map::L1Map;
use std::hint::black_box;

fn main() {
    black_box(L1Map::<u64, u64>::exchange as *const ());
    // More users of `entry`, so that it stays a function of its own as in the node.
    black_box(L1Map::<u64, u64>::insert as *const ());
    black_box(L1Map::<u64, f64>::insert as *const ());
}
