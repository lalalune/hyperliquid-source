#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type K = [u64; 4];
type V = [u64; 9];
#[repr(C)]
struct Wide(Map<K, V>, Map<(), V>);
#[repr(C)]
struct Narrow(Map<K, ()>, Map<[u8; 20], ()>);
fn keep<T>() {
    black_box(drop_in_place::<T> as *const ());
}
fn main() {
    keep::<Wide>();
    keep::<Narrow>();
    keep::<std::collections::BTreeMap<(), V>>();
    keep::<std::collections::BTreeMap<[u8; 20], ()>>();
    black_box(IntoIter::<K, V>::next as *const ());
    black_box(IntoIter::<K, ()>::next as *const ());
}
