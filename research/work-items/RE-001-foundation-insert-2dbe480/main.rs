// MIT. Static roots for L1Map<u64, BTreeSet<u64>>. Never run this harness.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;
mod drain;

use std::{collections::BTreeSet, hint::black_box};
type Value = BTreeSet<u64>;
type Map = l1_map::L1Map<u64, Value>;

fn first(map: &mut Map, key: u64, value: Value, next: Value) {
    *map.entry(key).or_insert(value) = next;
}

fn second(map: &mut Map, key: u64, value: fn() -> Value, next: Value) {
    *map.entry(key).or_insert_with(value) = next;
}

fn main() {
    black_box(Map::insert as *const ());
    black_box(first as *const ());
    black_box(second as *const ());
    drain::retain();
    views::retain();
}
