//! Probe binary: the model is compiled inside the executable crate, as one codegen
//! unit group of the target's reth-chainspec fork. It is never executed.
#[path = "lib.rs"]
pub mod model;

use ext as _;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(model::types::ChainSpecBuilder::build as fn(_) -> _);
}
