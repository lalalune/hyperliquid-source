#![forbid(unsafe_code)]
#![allow(dead_code)]

pub use node115_archive_block::{checked, reader, stored};
#[path = "../../../src/node115-db/archive-block/async_reader.rs"]
mod async_reader;
use async_reader::ReaderError;
use checked::CheckedArchiveRow;
use reader::{BlockReader, InvalidBlockHeight};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Item = Result<CheckedArchiveRow, ReaderError>;

fn retain<F: FnOnce() -> Item + Send + 'static>(_: F) {
    black_box(tokio::task::spawn_blocking::<F, Item> as fn(F) -> _);
}

fn point(reader: BlockReader, height: u64) {
    retain(move || {
        reader
            .block(height)
            .map_err(|InvalidBlockHeight(n)| ReaderError::InvalidHeight(n))
    })
}

fn main() {
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    black_box(point as fn(_, _));
}
