//! Build for the error type of JSON. Never run. In one program LLVM merges the two writers of `Trigger`.
#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../held.rs"]
mod held;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(serde_json::to_vec::<held::Tagged> as *const ());
}
