//! Keep the lookup and replacement paths available to ThinLTO.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod l1_map;
use l1_map::L1Map;

#[cfg(feature = "upstream")]
use vector_insert_probe::Item;
#[cfg(not(feature = "upstream"))]
include!("../../lib.rs");

type Key = [u8; 20];
type Value = Vec<Item>;
type Map = L1Map<Key, Value>;

fn insert(map: &mut Map, key: Key, value: Value) -> Option<Value> {
    map.insert(key, value)
}

fn eager(map: &mut Map, key: Key, value: Value) -> &mut Value {
    map.entry(key).or_insert(value)
}

fn lazy(map: &mut Map, key: Key, make: fn() -> Value) -> &mut Value {
    map.entry(key).or_insert_with(make)
}

fn main() {
    std::hint::black_box((insert as *const (), eager as *const (), lazy as *const ()));
}
