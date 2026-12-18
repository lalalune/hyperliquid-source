#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn keys<V>(map: &L1Map<String, V>) -> Vec<&String> {
    map.iter().map(|(k, _)| k).collect()
}
fn main() {
    std::hint::black_box(keys::<u8> as *const ());
    std::hint::black_box(keys::<u32> as *const ());
}
