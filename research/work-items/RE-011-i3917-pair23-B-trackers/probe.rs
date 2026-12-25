#![forbid(unsafe_code)]
#![allow(dead_code)]
mod entry;
use entry::*;
use std::{collections::BTreeMap, hint::black_box};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(store as fn(Slot<'_>, Value) -> Occupied<'_>);
    black_box(tree as fn(_, _) -> _);
    black_box(queue as fn(_, _, _, _));
    black_box(std::collections::btree_map::IntoIter::<[u8; 20], u64>::next as fn(_) -> _);
    black_box(std::collections::btree_map::IntoIter::<[u8; 20], u64>::next_back as fn(_) -> _);
    let mut rows = black_box(BTreeMap::new());
    let value = Value(Weights::Large(BTreeMap::new()), [0; 20], [0; 20]);
    black_box(rows.insert(black_box([0u8; 32]), black_box(value)));
}
