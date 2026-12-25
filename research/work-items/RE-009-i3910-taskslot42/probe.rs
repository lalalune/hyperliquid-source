// MIT. Compile the established range-reader task, preserving the Tokio vtable.
// This driver is only used to emit ET_REL objects.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

mod arch;
use std::hint::black_box;
use tokio::task::JoinHandle;

#[inline(never)]
fn spawn(reader: arch::BlockReader, start: u64, end: u64) -> JoinHandle<Vec<arch::Row>> {
    tokio::task::spawn_blocking(move || reader.range_query_inclusive(start, end))
}

fn main() {
    black_box(spawn as fn(_, _, _) -> _);
}
