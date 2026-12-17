use std::{cmp::Ordering, collections::VecDeque, hint::black_box};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../../src/node115-base/src/ring_search.rs"]
pub mod ring_search;
#[path = "../../../../src/node115-base/src/wide_key.rs"]
pub mod wide_key;
use wide_key::Key;

fn keep_search<T, F: FnMut(&T) -> Ordering>(_: F) {
    black_box(VecDeque::<T>::binary_search_by::<F> as *const ());
}

fn main() {
    let key = Key([0; 4]);
    keep_search(ring_search::compare_key::<Key, [u64; 4]>(&key));
}
