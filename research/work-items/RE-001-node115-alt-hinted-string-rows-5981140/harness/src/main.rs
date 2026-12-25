//! MessagePack readers of two maps from a text to an integer. Compiled and compared, never run.
#![forbid(unsafe_code)]
use rows::{Text, Unvalidated};
use serde::Deserialize;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn read<'a, V: Deserialize<'a>>(bytes: &'a [u8]) {
    let _ = std::hint::black_box(rmp_serde::from_slice::<map::Rows<Text, V>>(bytes));
}

fn main() {
    let text = std::env::args().nth(1).unwrap_or_default();
    read::<Unvalidated<u32>>(text.as_bytes());
    read::<Unvalidated<u64>>(text.as_bytes());
}
