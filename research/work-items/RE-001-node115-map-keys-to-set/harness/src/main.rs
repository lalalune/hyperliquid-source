//! Compile-only program: ordered sets collected from the keys of maps.
#![allow(dead_code)]
mod jem;
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;
pub type User = [u8; 20];
/// Stand-in for the map value. #115 fixes its size only: the bucket has 0x98 bytes with the key at 0x80.
pub type Value = [u64; 15];
#[inline(never)]
pub fn users(map: &IndexMap<User, Value>) -> BTreeSet<User> {
    map.keys().copied().collect()
}
fn main() {
    black_box(users as fn(&IndexMap<User, Value>) -> BTreeSet<User>);
}
