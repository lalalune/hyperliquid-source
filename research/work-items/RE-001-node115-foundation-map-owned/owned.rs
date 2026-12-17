#![forbid(unsafe_code)]
#![allow(dead_code)]
use node115_base::l1_map::OccupiedEntry;
use std::{hint::black_box, ptr::drop_in_place, sync::Arc};
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Value {
    header: [u64; 2],
    group: Group,
}
pub struct Group {
    shared: Arc<Vec<u8>>,
    items: Batch,
    tail: u64,
}
struct Batch {
    items: Vec<Item>,
    tail: [u64; 4],
}
#[repr(C)]
pub struct Item {
    header: [u64; 2],
    payload: Payload,
}
pub struct Payload {
    rows: Vec<Payload>,
    extra: [u64; 40],
}
pub fn retain() {
    black_box(OccupiedEntry::<[u64; 4], Value>::insert as *const ());
    black_box(drop_in_place::<Group> as *const ());
    black_box(drop_in_place::<Vec<Item>> as *const ());
    black_box(drop_in_place::<Payload> as *const ());
}
