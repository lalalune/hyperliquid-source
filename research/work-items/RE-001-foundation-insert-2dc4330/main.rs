// MIT. Keep one monomorphization reachable during ThinLTO. Compile only.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;

#[cfg(unit)]
type Key = [u8; 32];
#[cfg(unit)]
type Value = ();

#[cfg(record)]
type Key = [u8; 20];
#[cfg(record)]
#[repr(C)]
pub struct Value([u32; 3], bool, [u8; 23]);

fn main() {
    std::hint::black_box(l1_map::L1Map::<Key, Value>::insert as *const ());
}
