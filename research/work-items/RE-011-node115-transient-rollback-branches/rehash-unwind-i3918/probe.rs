//! Retain the Rust sysroot hashbrown guard as a dependency comparison.
use std::collections::HashMap;

#[inline(never)]
pub fn compact(map: &mut HashMap<[u8; 20], HashMap<[u64; 4], [u64; 4]>>) {
    map.reserve(1);
}

fn main() {
    let mut map = HashMap::new();
    compact(&mut map);
    std::hint::black_box(map);
}
