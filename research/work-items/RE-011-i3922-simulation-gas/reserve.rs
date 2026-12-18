// MIT. Compile-only probe of growth for the real REVM account cache.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use revm_database::{primitives::Address, Cache, DbAccount};
use std::hint::black_box;
pub fn reserve(cache: &mut Cache, address: Address, value: DbAccount, n: usize) {
    black_box(cache.accounts.insert(address, value));
    let _ = black_box(cache.accounts.try_reserve(n));
}
fn main() {
    black_box(grow::<usize> as *const ());
    black_box(grow::<u32> as *const ());
    black_box(grow::<[u8; 20]> as *const ());
    black_box(reserve as *const ());
}
#[inline(never)]
fn grow<K: std::hash::Hash + Eq>(map: &mut std::collections::HashMap<K, usize>, n: usize) {
    let _ = black_box(map.try_reserve(n));
}
