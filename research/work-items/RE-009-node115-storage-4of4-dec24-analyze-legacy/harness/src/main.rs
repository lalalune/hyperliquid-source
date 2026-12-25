//! Keeps `Bytecode::new_legacy`, whose out-of-line part is revm-bytecode's `analyze_legacy`.
use revm_bytecode::{primitives::Bytes, Bytecode};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn legacy(code: Bytes) -> Bytecode {
    Bytecode::new_legacy(code)
}

fn main() {
    black_box(legacy as fn(Bytes) -> Bytecode);
}
