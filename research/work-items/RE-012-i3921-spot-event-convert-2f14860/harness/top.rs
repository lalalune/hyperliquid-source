// SPDX-License-Identifier: MIT
#![no_main]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
extern crate state;
#[unsafe(no_mangle)]
pub extern "C" fn main() -> usize {
    std::hint::black_box(state::spot_event as usize) ^ std::hint::black_box(state::record_from as usize)
}
