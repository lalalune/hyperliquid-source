//! Row layouts read from node 115 `VecDeque::partition_point` code. The row types are layout stand-ins.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::collections::VecDeque;
use std::hint::black_box;
pub use ruint::Uint;

pub type U256 = Uint<256, 4>;

pub mod rows {
    use super::*;
    pub fn below<V>(queue: &VecDeque<(U256, V)>, key: &U256) -> usize { queue.partition_point(|(k, _)| k < key) }
}

pub fn keep() {
    black_box(rows::below::<[u64; 4]> as *const ());
}
