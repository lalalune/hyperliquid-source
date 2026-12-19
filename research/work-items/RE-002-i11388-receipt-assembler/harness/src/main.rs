//! Probe binary: the model is compiled inside the executable crate so its local
//! callees get direct calls, as the target's 0x1756b90 and 0x16c1830 do.
#[path = "lib.rs"]
pub mod model;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(model::assemble as fn(_, _, _, _) -> _);
    std::hint::black_box(&model::CALLEES);
}
