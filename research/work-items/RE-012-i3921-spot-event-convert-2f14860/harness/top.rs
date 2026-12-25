// SPDX-License-Identifier: MIT
#![no_main]
mod jemalloc;
#[global_allocator]
static ALLOC: jemalloc::Jemalloc = jemalloc::Jemalloc;
extern crate state;
#[unsafe(no_mangle)]
pub extern "C" fn main() -> usize {
    std::hint::black_box(state::spot_event as *const () as usize) ^ std::hint::black_box(state::record_from as *const () as usize)
}
