//! Independent model of node #115 code: only the machine code is compared, names are descriptive. Compiled, never run.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod health;
mod state;
fn main() {
    if std::env::args().count() > 1 { health::run(); }
}
