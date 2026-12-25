//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod spot_deploy;
mod state;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { spot_deploy::anchor(); }
