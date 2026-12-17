#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/src/snapshot.rs"]
pub mod snapshot;
use snapshot::{Entries200, Entries208};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(std::ptr::drop_in_place::<Entries200> as unsafe fn(*mut Entries200));
    black_box(std::ptr::drop_in_place::<Entries208> as unsafe fn(*mut Entries208));
}
