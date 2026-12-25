//! 0x2eedb70: 8-byte key, three plain words as value.
//! The types are layout stand-ins.
#![allow(dead_code)]
#[path = "../../shared/closure/mod.rs"]
mod l1_map;
use l1_map::L1Map;
type Key = u64;
type Value = [u64; 3];

pub fn add(map: &mut L1Map<Key, Value>, k: Key, v: Value) -> Option<Value> {
    map.insert(k, v)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}
