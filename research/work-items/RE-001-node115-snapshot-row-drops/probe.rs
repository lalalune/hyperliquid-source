// Layout representatives for the #115 L4 snapshot cleanup paths.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{hint::black_box, mem::size_of, ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
struct Row(L1Map<u64, [u64; 3]>, [u64; 7]);

enum Choice {
    First,
    Second,
    Full(String, Vec<Row>, u64),
}

#[repr(C)]
struct Entry([u64; 3], Choice);

const _: () = {
    assert!(size_of::<Row>() == 88);
    assert!(size_of::<Choice>() == 56);
    assert!(size_of::<Entry>() == 80);
};

fn keep<T>() {
    black_box(drop_in_place::<T> as *const ());
}

fn main() {
    #[cfg(prefixed)]
    keep::<Entry>();
    #[cfg(not(prefixed))]
    keep::<Choice>();
    keep::<std::collections::BTreeMap<u64, [u64; 3]>>();
}
