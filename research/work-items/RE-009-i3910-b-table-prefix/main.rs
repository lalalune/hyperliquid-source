#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/src/table_prefix.rs"]
mod prefix;
use prefix::TablePrefix;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(TablePrefix::base as *const ());
    black_box(TablePrefix::with_hash as *const ());
    black_box(TablePrefix::height_key as *const ());
    black_box(TablePrefix::hash_key as *const ());
    black_box(join as *const ());
}
fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}
