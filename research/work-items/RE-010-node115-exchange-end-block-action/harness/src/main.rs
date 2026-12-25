//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(l1::short::block_action::keep());
    black_box(l1::long::block_action::keep());
}
