// MIT. Retain the independently reconstructed map and its iterator destructor.
#![forbid(unsafe_code)]
use node115_base::l1_map::L1Map;
use std::{collections::{BTreeMap, btree_map::IntoIter}, hint::black_box};
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(BTreeMap::<u64, i64>::remove::<u64> as *const ());
    black_box(L1Map::<u64, i64>::remove as *const ());
    black_box(L1Map::<u64, i64>::entry as *const ());
    black_box(std::mem::drop::<IntoIter<u64, i64>> as *const ());
}
