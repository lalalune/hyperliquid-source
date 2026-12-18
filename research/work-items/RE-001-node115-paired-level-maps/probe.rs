#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{collections::btree_map::IntoIter, hint::black_box, num::NonZeroI64, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Row([u64; 6], Pair, [u64; 2]);
struct Pair(Map<u64, [u64; 2]>, std::collections::VecDeque<[u64; 4]>);

fn keep<K, V>() {
    black_box(drop_in_place::<IntoIter<K, V>> as *const ());
    black_box(IntoIter::<K, V>::next as *const ());
}
type Side = Map<NonZeroI64, Row>;
#[repr(C)]
#[cfg(not(fields))]
struct State([Side; 2]);
#[cfg(fields)]
#[repr(C)]
struct State(Side, Side);
fn main() {
    #[cfg(not(iterator))]
    black_box(drop_in_place::<State> as *const ());
    keep::<NonZeroI64, Row>();
    keep::<u64, [u64; 2]>();
    #[cfg(not(iterator))]
    black_box(drop_in_place::<std::collections::VecDeque<(NonZeroI64, Row)>> as *const ());
}
