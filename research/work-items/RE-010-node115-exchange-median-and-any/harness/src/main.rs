//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
macro_rules! x10 {
    ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* };
}
mod l1_map;
mod reserves;
mod users;
use l1::median::median;
use l1_map::L1Map;
use reserves::*;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    users::keep();
    black_box(reserves::weight as fn(u64));
    black_box([any_open as fn(&L1Map<u64, Row>) -> bool, any_first]);
    black_box(median as fn(&[u64]) -> u64);
}
