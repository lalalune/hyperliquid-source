//! User-filter collectors of three info queries and the closures that call them, node #115.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod collectors;
pub mod lock;
pub mod model;
pub mod reads;
fn main() {
    reads::keep();
}
