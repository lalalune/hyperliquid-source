// MIT. Compile-only layout for node #115 transaction removal.
#![allow(dead_code)]
extern crate bridge;
mod allocator;
mod l1_map;

fn main() {
    use l1_map::L1Map;
    use std::sync::Arc;
    std::hint::black_box(std::collections::BTreeMap::<[u8; 32], Arc<Vec<u8>>>::remove::<[u8; 32]> as *const ());
    std::hint::black_box(L1Map::<[u8; 32], Arc<Vec<u8>>>::remove as *const ());
}
