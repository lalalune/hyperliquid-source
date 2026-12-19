//! Probe binary: the model is compiled inside the executable crate. It is never executed.
#[path = "lib.rs"]
pub mod model;

use ext as _;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(model::evm_rpc::boxed as fn(_, _, _, _, _) -> _);
    std::hint::black_box(model::other_tables_users as fn(_, _) -> _);
}
