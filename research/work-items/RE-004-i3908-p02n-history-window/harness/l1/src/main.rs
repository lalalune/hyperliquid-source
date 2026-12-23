#![forbid(unsafe_code)]
#![allow(dead_code)]
mod events;
#[path = "dex_registry/clearinghouses.rs"]
mod clearinghouses;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    events::anchor();
}
