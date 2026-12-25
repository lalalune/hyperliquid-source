//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
mod orders;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(orders::trigger_row as fn(&mut _, &_, &_) -> _);
}
