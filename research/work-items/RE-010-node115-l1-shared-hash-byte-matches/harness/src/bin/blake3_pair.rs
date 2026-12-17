#![forbid(unsafe_code)]
#![allow(dead_code)]
//! BLAKE3 over a two-element value (0x38d2920, 0x38d2b00).
//! The payload fields are stand-ins. Only the argument shape is taken from #115.

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../hashing.rs"]
mod hashing;

use serde::Serialize;
use std::hint::black_box;
use std::collections::BTreeMap;

#[derive(Serialize, Clone, Default)]
pub struct Item {
    id: u64,
    name: String,
    parts: Option<Vec<u16>>,
    tags: BTreeMap<String, u8>,
}

#[derive(Serialize, Default)]
pub struct Left {
    items: Vec<Item>,
    name: String,
    time: Option<u64>,
    extra: BTreeMap<String, Vec<u8>>,
}

#[derive(Serialize, Default)]
pub struct Right {
    rows: Vec<Item>,
    name: String,
    time: Option<u64>,
    extra: BTreeMap<String, Vec<u8>>,
}

fn main() {
    let (left, right) = (black_box(Left::default()), black_box(Right::default()));
    let hash: fn(&(_, _)) -> blake3::Hash = hashing::rmp_blake3::<(&Left, &Right)>;
    black_box(black_box(hash)(&(&left, &right)));
}
