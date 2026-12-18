use std::{cmp::Ordering, collections::VecDeque, hint::black_box};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../../src/node115-base/src/ring_search.rs"]
pub mod ring_search;
#[path = "../../../../src/node115-base/src/tagged_key.rs"]
pub mod tagged_key;
use tagged_key::{Key, Scalar};

fn keep_search<T, F: FnMut(&T) -> Ordering>(_: F) {
    black_box(VecDeque::<T>::binary_search_by::<F> as *const ());
}

fn main() {
    keep_search(ring_search::compare_key::<i64, [u64; 16]>(&0));
    keep_search(ring_search::compare_key::<[u8; 4], [u32; 3]>(&[0; 4]));
    keep_search(ring_search::compare_key::<[u8; 4], [u64; 4]>(&[0; 4]));
    keep_search(ring_search::compare_key::<Key, u64>(&Key::Scalar(Scalar::NativePx)));
}
