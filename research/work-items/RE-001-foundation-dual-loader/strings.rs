// MIT. Layout from RE-001-node115-dedup-iter-drops-p02.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{hint::black_box, mem::size_of};

#[repr(C)]
struct Row([u64; 4], String, [u64; 11]);
#[repr(C)]
struct Value(Vec<Row>, [u64; 11]);
#[cfg(wrong)]
type Key = [u8; 24];
#[cfg(not(wrong))]
type Key = String;

const _: () = {
    assert!(size_of::<Row>() == 144);
    assert!(std::mem::offset_of!(Row, 1) == 32);
    assert!(size_of::<Value>() == 112);
    assert!(size_of::<(Key, Value)>() == 136);
};

fn main() {
    black_box(L1Map::<Key, Value>::insert as *const ());
}
