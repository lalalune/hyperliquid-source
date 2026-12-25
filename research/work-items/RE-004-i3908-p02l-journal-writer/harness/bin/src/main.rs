#![forbid(unsafe_code)]
#![allow(dead_code)]
mod events;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    events::anchor();
}
