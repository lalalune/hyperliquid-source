//! Independent model of node #115 code: only the machine code is compared, names are descriptive. Compiled, never run.
#![allow(dead_code, unexpected_cfgs)] // `second_copy` is set by the build of 0x40630d0
mod base;
#[allow(non_snake_case)]
mod ust;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { ust::run(a[1].as_bytes()); }
}
