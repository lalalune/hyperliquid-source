//! Harness of the position row collector 0x2370ff0. `fill` and `positions::bulk` only give the small crate enough other code.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod fill;
pub mod map;
pub mod positions;
fn main() {
    fill::keep();
    positions::bulk();
    std::hint::black_box(positions::rows as *const ());
    std::hint::black_box(positions::both as *const ());
    std::hint::black_box(positions::step());
}
