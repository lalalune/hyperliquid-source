#![forbid(unsafe_code)]
use node115_archive_block::{index::ArchiveIndex, reader::BlockReader};
use node115_rocksdb_checkpoint::OwnedHome;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let home = std::env::args().nth(1).unwrap();
    let hub = OwnedHome::<false>::new(home).into_hub(Some(0));
    let index = ArchiveIndex::new(&hub).unwrap();
    let hash: [u8; 32] = black_box([7; 32]);
    let i = black_box(&index);
    let reader = BlockReader::new(&hub).unwrap();
    println!("{:?}", black_box(&reader).block(black_box(1)).map(|_| ()));
    println!("{:?} {:?}", i.transaction(&hash), i.block_number(&hash));
}
