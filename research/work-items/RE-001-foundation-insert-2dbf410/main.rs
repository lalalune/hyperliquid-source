#![allow(dead_code)]
mod allocator;
#[path="base/src/l1_map/mod.rs"]
mod l1_map;
mod drain;
use std::collections::BTreeSet;
fn main() {
    std::hint::black_box(l1_map::L1Map::<[u8;20],BTreeSet<u64>>::insert as *const ());
    drain::retain();
    views::retain();
}
