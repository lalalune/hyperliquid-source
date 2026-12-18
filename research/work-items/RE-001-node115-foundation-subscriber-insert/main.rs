#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;
fn main() {
    std::hint::black_box(subscribe as *const ());
    std::hint::black_box(l1_map::L1Map::<[u8; 20], rows::Subscriber>::insert as *const ());
}
#[inline(never)]
fn subscribe(
    map: &mut l1_map::L1Map<[u8; 20], rows::Subscriber>,
    key: [u8; 20],
    tag: [u8; 4],
    sender: up::Sender,
) {
    map.insert(key, rows::Subscriber { tag, sender });
}
