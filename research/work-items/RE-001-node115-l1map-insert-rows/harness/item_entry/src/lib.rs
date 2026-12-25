//! 0x4dc5680: `entry` for a 20-byte key and a 112-byte value that owns a vector of 144-byte rows.
//! The types are layout stand-ins.
#![allow(dead_code)]
#[path = "../../shared/borrow/mod.rs"]
mod l1_map;
use l1_map::L1Map;
pub struct Item(pub [u64; 4], pub String, pub [u64; 11]);
pub struct V112(pub Vec<Item>, pub [u64; 11]);
type Key = [u8; 20];
type Value = V112;
pub fn keep() {
    std::hint::black_box(L1Map::<Key, Value>::entry as *const ());
}
