//! 0x2dbff30: 20-byte key, one owned byte buffer as value.
//! The types are layout stand-ins.
#![allow(dead_code)]
#[path = "../../shared/borrow/mod.rs"]
mod l1_map;
use l1_map::L1Map;
type Key = [u8; 20];
type Value = String;

pub fn add(map: &mut L1Map<Key, Value>, k: Key, v: Value) -> Option<Value> {
    map.insert(k, v)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}
