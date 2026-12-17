#![forbid(unsafe_code)]
use node115_abci_blake3::Blake3Hasher;
use std::io::{Result, Write};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Sink(pub Blake3Hasher);

impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        self.0.update(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

#[path = "../../../src/node115-db/src/snapshot_root.rs"]
pub mod snapshot_root;
type Node = snapshot_root::SnapshotRoot<Sink>;

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Node> as unsafe fn(*mut Node));
}
