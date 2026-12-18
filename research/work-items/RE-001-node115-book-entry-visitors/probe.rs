#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::Deserialize;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize)]
enum Entry<T> {
    #[serde(rename = "v")]
    Vacant(usize),
    #[serde(rename = "o")]
    Occupied(T),
}
#[derive(Deserialize)]
struct BookOrder {
    prev: Option<usize>,
    next: Option<usize>,
    core: OrderCore,
}
#[derive(Deserialize)]
#[repr(C)]
struct OrderCore {
    first: [u64; 6],
    children: Vec<u64>,
    parent: Option<u64>,
    other: Option<Vec<[u8; 32]>>,
    rest: [u64; 16],
}
const _: () = assert!(size_of::<Entry<BookOrder>>() == 272);
pub fn exercise(bytes: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Vec<OrderCore>>(bytes)));
    drop(black_box(rmp_serde::from_slice::<Vec<Entry<BookOrder>>>(bytes)));
}
