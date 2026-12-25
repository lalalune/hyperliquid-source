//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    l1::keep();
    black_box(l1::exchange::run0 as fn(&mut _, &_, &_) -> _);
    black_box(l1::exchange::run1 as fn(&mut _, &_, &_) -> _);
    black_box(l1::exchange::run2 as fn(&mut _, &_, &_) -> _);
}
