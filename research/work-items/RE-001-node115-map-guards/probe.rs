#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type B = (Map<u64, [u64; 11]>, Map<u64, [u64; 11]>);
#[repr(C)]
struct Large([u64; 7], Map<[u64; 6], B>);
fn keep<K, V>() {
    black_box(drop_in_place::<IntoIter<K, V>> as *const ());
    black_box(IntoIter::<K, V>::next as *const ());
}
fn main() {
    keep::<u64, Large>();
    keep::<[u64; 6], B>();
    keep::<u64, [u64; 11]>();
}
