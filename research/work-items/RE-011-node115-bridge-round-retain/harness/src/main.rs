//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use std::hint::black_box;

mod l1_map;
mod partition;
mod rounds;
mod users;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(rounds::retain as fn(&mut l1_map::L1Map<u64, rounds::Round>, rounds::Scan));
    users::keep();
    partition::keep();
}
