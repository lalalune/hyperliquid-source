// MIT. Compile-only witnesses for the three node #115 inserts.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;

#[cfg(priority)]
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Key(std::cmp::Reverse<u32>, u64);
#[cfg(priority)]
pub type Value = u64;

#[cfg(not(priority))]
type Key = u64;
#[cfg(vector)]
pub type Value = Vec<u64>;

#[cfg(record)]
use std::sync::Arc;
#[cfg(record)]
pub struct Handle {
    pub a: Arc<u64>,
    pub b: Arc<String>,
    pub c: [u64; 3],
}
#[cfg(record)]
pub struct Buffers {
    pub a: std::collections::VecDeque<[u64; 4]>,
    pub b: l1_map::L1Map<u64, [u64; 3]>,
    pub c: [u64; 2],
}
#[cfg(record)]
pub struct Value {
    pub a: Handle,
    pub b: Vec<String>,
    pub c: Vec<String>,
    pub d: Buffers,
}

const _: () = {
    #[cfg(priority)]
    assert!(std::mem::size_of::<(Key, Value)>() == 24);
    #[cfg(vector)]
    assert!(std::mem::size_of::<(Key, Value)>() == 32);
    #[cfg(record)]
    assert!(std::mem::size_of::<(Key, Value)>() == 176);
};

fn main() {
    std::hint::black_box(l1_map::L1Map::<Key, Value>::insert as *const ());
}
