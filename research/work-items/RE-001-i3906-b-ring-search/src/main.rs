use std::{cmp::Ordering, collections::VecDeque, hint::black_box};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../../src/node115-base/src/ring_search.rs"]
pub mod ring_search;

// Retain each concrete alloc function as a complete symbol for static comparison.
fn keep_search<T, F: FnMut(&T) -> Ordering>(_: F) {
    black_box(VecDeque::<T>::binary_search_by::<F> as *const ());
}

fn main() {
    keep_search(ring_search::compare_key::<(u64, bool), [u64; 3]>(&(
        0, false,
    )));
    keep_search(ring_search::compare_key::<(i32, u32, u32), [u32; 7]>(&(
        0, 0, 0,
    )));
}
