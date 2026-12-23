#![forbid(unsafe_code)]
#![allow(dead_code)]
//! The event writers are compiled in the executable crate: there the map constructor instance is
//! internal and called directly, as at 0x51fcc4e in the node.

mod events;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    events::anchor();
}
