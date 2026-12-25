//! Keeps the derived Clone of the storage ArchiveIndex out of line. Compiled only, never run.
#[path = "../../../../../src/node115-db/archive-block/index.rs"]
mod index;
use index::ArchiveIndex;
use node115_rocksdb_checkpoint::OwnedHome;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let hub = OwnedHome::<false>::new(std::env::args().nth(1).unwrap()).into_hub(Some(0));
    let index = ArchiveIndex::new(&hub).unwrap();
    // #115 reaches the clone through a separate function, from 0x2a06530.
    let copy = black_box(<ArchiveIndex as Clone>::clone as fn(&ArchiveIndex) -> ArchiveIndex);
    black_box(copy(&index));
}
