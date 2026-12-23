use revm_database::{DbAccount, primitives::Address};
use std::collections::hash_map::Entry;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    std::hint::black_box(Entry::<Address,DbAccount>::or_default as *const ());
}
