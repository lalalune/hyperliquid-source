// Layout probes for cleanup only. Field types stand for the widths and niches read by drop glue.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Map<const N: usize> = L1Map<u64, [u64; N]>;
#[repr(C)]
struct Row<const K: usize, const N: usize> {
    key: [u64; K],
    map: Map<N>,
}
#[repr(C)]
struct Tracker {
    a: Option<f64>,
    map: Map<5>,
    b: [u64; 2],
}
type Slot = Option<Details>;
#[repr(C)]
struct Details {
    a: Option<f64>,
    head: [u64; 8],
    v: Vec<u64>,
    id: [u64; 2],
    extra: Option<Vec<[u64; 4]>>,
    tail: [u64; 16],
}
fn keep<T>() {
    black_box(drop_in_place::<Result<T, serde_json::Error>> as *const ());
}
#[repr(C)]
struct Small {
    key: u64,
    map: L1Map<(), (Map<4>, Map<5>)>,
}
#[repr(C)]
struct Large {
    key: [u64; 8],
    a: Option<u64>,
    more: [u64; 3],
    map: L1Map<[u64; 4], (Map<4>, Map<5>)>,
}
fn main() {
    keep::<Small>();
    keep::<Large>();
    black_box(drop_in_place::<IntoIter<(), (Map<4>, Map<5>)>> as *const ());
    black_box(drop_in_place::<IntoIter<[u64; 4], (Map<4>, Map<5>)>> as *const ());
    keep::<Row<3, 4>>();
    keep::<Row<3, 5>>();
    keep::<Row<2, 5>>();
    keep::<Tracker>();
    keep::<Vec<Slot>>();
    black_box(IntoIter::<u64, [u64; 4]>::next as *const ());
    black_box(IntoIter::<u64, [u64; 5]>::next as *const ());
    black_box(drop_in_place::<Option<std::io::Error>> as *const ());
}
