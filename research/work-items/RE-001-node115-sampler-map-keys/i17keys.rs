#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Map = L1Map<u32, String>;
#[inline(always)]
fn keys(map: &Map) -> Vec<&u32> {
    map.iter().map(|(k, _)| k).collect()
}
#[inline(never)]
fn discard(map: &Map) {
    drop(keys(map));
}
#[inline(never)]
fn count(map: &Map) -> usize {
    keys(map).len()
}
fn main() {
    std::hint::black_box(discard as *const ());
    std::hint::black_box(count as *const ());
}
