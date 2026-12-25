//! Read closures of the profiled reader-writer lock in node #115, one per compared address.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod lock;
pub mod model;
pub mod reads;
#[cfg(test)]
mod tests;
fn main() {
    reads::keep();
}
