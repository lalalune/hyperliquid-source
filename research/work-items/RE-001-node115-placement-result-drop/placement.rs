#![allow(dead_code)]
use std::{hint::black_box, ptr::drop_in_place};
include!("../RE-001-i3925-vaults-error-drop/src/tags.rs");
#[path = "../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Rows(Vec<Row>, l1_map::L1Map<[u8; 20], Vec<u64>>);
struct Row([u64; 81]);
unsafe extern "Rust" {
    fn release_row(row: &mut Row);
}
impl Drop for Row {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_row(self) }
    }
}
#[repr(u128)]
enum Placement {
    Inner(Result<Rows, Error>),
    Other(Error),
}
fn main() {
    black_box(drop_in_place::<Rows> as *const ());
    black_box(drop_in_place::<Error> as *const ());
    black_box(drop_in_place::<std::io::Error> as *const ());
    black_box(drop_in_place::<Placement> as *const ());
}
