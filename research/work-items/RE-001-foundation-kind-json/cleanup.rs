#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use std::collections::BTreeMap;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Balance = l1_map::L1Map<u64, u64>;
type Row = ([u8; 20], Balance);
pub fn consume(map: BTreeMap<u64, u64>) {
    for entry in map {
        black_box(entry);
    }
}
pub fn discard(rows: Vec<Row>) {
    drop(rows)
}
pub fn hooks() {
    black_box(std::ptr::drop_in_place::<Vec<Row>> as unsafe fn(*mut Vec<Row>));
    black_box(std::ptr::drop_in_place::<Row> as unsafe fn(*mut Row));
}
