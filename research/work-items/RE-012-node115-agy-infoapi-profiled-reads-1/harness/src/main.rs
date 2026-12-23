//! MIT. Five profiled-lock read closures for Node #115 info-api:
//! 0x2a4a560, 0x2a389f0, 0x2a588d0 (outcomeTemplates), 0x2a58040,
//! and 0x2a3c600 (allBorrowLendReserveStates).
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
