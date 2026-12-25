// SPDX-License-Identifier: MIT
mod jemalloc;
// Driver: keeps every compared function reachable without letting LLVM see its arguments.
#[global_allocator]
static ALLOC: jemalloc::Jemalloc = jemalloc::Jemalloc;

fn main() {
    l1::keep();
}
