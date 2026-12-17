//! Compile-only BTreeMap collection probes with value shapes from the residual bulk_push census.
#![forbid(unsafe_code)]
use std::collections::BTreeMap;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Pair<A, B>(A, B);

#[inline(never)]
pub fn collect<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> {
    rows.into_iter().collect()
}

#[cfg_attr(keep_library, inline(never))]
pub fn keep() {
    black_box(collect::<[u8; 20], ([u32; 3], Option<[u8; 20]>)> as *const ());
    black_box(collect::<[u8; 20], Pair<[u32; 3], Option<[u8; 20]>>> as *const ());
    black_box(collect::<u64, Option<[u32; 15]>> as *const ());
    black_box(collect::<u64, Pair<Option<u32>, [u64; 7]>> as *const ());
}
