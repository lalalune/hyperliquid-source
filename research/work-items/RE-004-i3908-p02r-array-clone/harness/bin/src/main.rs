#![forbid(unsafe_code)]
//! Five callers clone a [Vec<Entry>; 3] field of a larger state, as the node does at
//! 0x54b1049, 0x54bd68c, 0x54cfe30, 0x54d5b5a and 0x55f1c3e. With callers like these the
//! clone's core::array::try_from_trusted_iterator instance stays out of line.

mod arr;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::process::exit(arr::anchor() as i32);
}
