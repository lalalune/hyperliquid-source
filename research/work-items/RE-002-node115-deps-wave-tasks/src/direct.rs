//! The same tasks compiled into the binary itself, where generic functions call each other directly.
#[path = "lib.rs"]
mod all;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() { all::run(std::env::args().count() as u64 + 2); }
