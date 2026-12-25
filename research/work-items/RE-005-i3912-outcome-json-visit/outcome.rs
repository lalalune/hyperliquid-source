//! Retain the StrRead decoder in a final ThinLTO crate for static comparison.
use node115_alt_trading_action_deserialize::outcome::OutcomeDeployOperation;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    io_error_users();
    black_box(serde_json::from_str::<OutcomeDeployOperation> as fn(_) -> _);
}
