#![forbid(unsafe_code)]
use node115_agy_risk_position_b1::{position_merge, Position};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(position_merge as fn(&mut Position, u64, &Position));
}
