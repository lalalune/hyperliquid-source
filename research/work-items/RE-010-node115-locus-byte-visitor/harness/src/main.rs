//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod base;
#[allow(non_snake_case)]
mod locus;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 {
        locus::run(a[1].as_bytes());
    }
}
