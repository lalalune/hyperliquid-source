#![allow(dead_code)]
#[path = "../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Address = [u8; 20];
#[repr(C)]
struct Value(Map<Address, ()>, Map<Address, ()>);
#[repr(C)]
struct State(u64, Map<(), Value>);
#[repr(C)]
struct Votes(
    String,
    Map<(), State>,
    [u64; 2],
    Map<Address, u64>,
    [u64; 3],
);
fn keep<T: ?Sized>() {
    black_box(drop_in_place::<T> as *const ());
}
fn main() {
    const {
        assert!(size_of::<Votes>() == 128);
    }
    keep::<Votes>();
    keep::<std::collections::BTreeMap<Address, u64>>();
    keep::<[((), State)]>();
    black_box(IntoIter::<(), State>::next as *const ());
    black_box(IntoIter::<(), Value>::next as *const ());
    keep::<std::collections::BTreeMap<(), State>>();
    keep::<std::collections::BTreeMap<(), Value>>();
    keep::<std::collections::BTreeMap<Address, ()>>();
    keep::<State>();
    keep::<Value>();
}
