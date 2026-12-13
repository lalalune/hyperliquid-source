//! The #115 insertions receive the value in xmm0. Keep the integer ABI as a control.
use node115_base::l1_map::L1Map;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

static INTEGER: fn(&mut L1Map<u64, u64>, u64, u64) -> Option<u64> = L1Map::insert;
static FLOAT: fn(&mut L1Map<u64, f64>, u64, f64) -> Option<f64> = L1Map::insert;

#[inline(never)]
pub fn retain() {
    black_box(&INTEGER);
    black_box(&FLOAT);
}
