//! Harness of wave 32. It only keeps the functions alive; nothing here is meant to run.
#![allow(dead_code)]
mod collect;
mod jem_shim;
mod table;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    black_box(collect::ips as fn(&_, &_) -> _);
    black_box(table::index as fn(&_, &_) -> _);
}
