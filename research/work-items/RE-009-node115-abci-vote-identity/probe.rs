#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Block = [u64; 9];
type A = L1Map<[u8; 32], Block>;
type B = L1Map<[u8; 20], Block>;
type Old = (A, B, [u8; 32]);
const _: () = {
    assert!(size_of::<([u8; 32], Block)>() == 104);
    assert!(size_of::<([u8; 20], Block)>() == 96);
    assert!(size_of::<Old>() == 96);
    assert!(std::mem::offset_of!(Old, 1) == 32);
    assert!(std::mem::offset_of!(Old, 2) == 64);
};
fn main() {
    black_box(drop_in_place::<Old> as *const ());
    black_box(<IntoIter<[u8; 32], Block> as Iterator>::next as *const ());
    black_box(<IntoIter<[u8; 20], Block> as Iterator>::next as *const ());
}
