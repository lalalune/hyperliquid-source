// SPDX-License-Identifier: MIT
mod jemalloc;
#[global_allocator]
static ALLOC: jemalloc::Jemalloc = jemalloc::Jemalloc;

fn main() {
    l1::anchor();
}
