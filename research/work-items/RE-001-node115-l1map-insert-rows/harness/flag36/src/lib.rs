//! 0x4dd8960: 20-byte key, 36-byte value with a flag at +0xc.
//! The types are layout stand-ins.
#![allow(dead_code)]
#[path = "../../shared/borrow/mod.rs"]
mod l1_map;
use l1_map::L1Map;
/// Declaration order is memory order.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pair<A, B>(pub A, pub B);
type Key = [u8; 20];
type Value = Pair<[u32; 3], Pair<bool, [u32; 5]>>;

pub fn add(map: &mut L1Map<Key, Value>, k: Key, v: Value) -> Option<Value> {
    map.insert(k, v)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}
