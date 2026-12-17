use bincode_fork::{
    de::{BlockHeaderWire, ReplayWire},
    Decode, SliceReader,
};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(<BlockHeaderWire as Decode>::decode::<SliceReader> as fn(_) -> _);
    black_box(<ReplayWire as Decode>::decode::<SliceReader> as fn(_) -> _);
}
