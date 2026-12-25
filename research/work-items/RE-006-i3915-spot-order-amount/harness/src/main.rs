//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use exchange::amount;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(amount::spot as fn(_, _, _, _, &_) -> _);
}
