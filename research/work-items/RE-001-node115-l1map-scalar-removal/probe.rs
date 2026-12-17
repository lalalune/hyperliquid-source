//! RE-001 #3906. Direct removal through the hybrid map's two representations.
#![forbid(unsafe_code)]
use node115_base::l1_map::L1Map;
use std::collections::BTreeMap;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// These choices distinguish compiler symbols only. The node value types are unknown.
#[cfg(scalar)]
type Value = u64;
#[cfg(peer)]
type Value = i64;

fn main() {
    black_box(BTreeMap::<u64, Value>::remove::<u64> as *const ());
    black_box(L1Map::<u64, Value>::remove as *const ());
    black_box(L1Map::<u64, Value>::entry as *const ());
}
