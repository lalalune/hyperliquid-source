//! Build target only; nothing here is run.
use std::hint::black_box;
pub mod clearinghouse;
pub mod defaults;
pub mod keep;
pub mod reserved;
pub mod rows;
pub mod scan;
pub mod user_state;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn random_address() -> l1::Address {
    black_box([7; 20])
}

fn main() {
    black_box(user_state::user_part as *const ());
    black_box(clearinghouse::clearinghouse_state as *const ());
    black_box(clearinghouse::drain as *const ());
    black_box(clearinghouse::keep as *const ());
    black_box(scan::liquidation_price as *const ());
    black_box(scan::keep as *const ());
    keep::keep();
}
