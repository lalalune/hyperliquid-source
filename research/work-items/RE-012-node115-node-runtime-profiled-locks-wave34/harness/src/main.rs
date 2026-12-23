//! Readers and writers of the profiled reader-writer lock in node #115, one per compared address.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod counted;
pub mod lock;
pub mod model;
pub mod reads;
pub mod tracker;
pub mod writes;
#[cfg(test)]
mod tests;
fn main() {
    reads::keep();
    writes::keep();
    counted::keep();
}
