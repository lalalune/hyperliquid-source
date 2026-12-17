#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Keccak-256 over a vector of 0x38-byte rows (0x4e36af0).
//! The payload fields are stand-ins. Only the argument shape is taken from #115.

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../hashing.rs"]
mod hashing;

use serde::Serialize;
use std::hint::black_box;

#[derive(Serialize)]
pub struct Row {
    parts: Vec<(u64, String)>,
    id: u64,
    name: String,
}

/// A second user keeps the slice serializer out of line, as in #115.
#[derive(Serialize)]
pub struct Rows(Vec<Row>);

fn main() {
    let rows: Vec<Row> = black_box(Vec::new());
    let hash: fn(&Vec<Row>) -> [u8; 32] = hashing::rmp_keccak256::<Vec<Row>>;
    black_box(black_box(hash)(&rows));
    let rows = black_box(Rows(Vec::new()));
    let hash: fn(&Rows) -> [u8; 32] = hashing::rmp_keccak256::<Rows>;
    black_box(black_box(hash)(&rows));
}
