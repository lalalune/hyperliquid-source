#![forbid(unsafe_code)]
use alloy_consensus::Header;
use serde_json::from_str;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn retain() {
    std::hint::black_box(from_str::<Vec<Header>> as *const ());
    std::hint::black_box(from_str::<Vec<u64>> as *const ());
}

#[cfg(direct)]
fn main() {
    retain()
}
