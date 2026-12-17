mod folds;
use folds::*;
use std::collections::VecDeque;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(open_interest as fn(_, _) -> _);
    black_box(at_cap as fn(_, _) -> _);
    black_box(mapped_total as fn(_, _) -> _);
    black_box(cached_total as fn(_, _) -> _);
    black_box(last as fn(_) -> _);
    // The target passes the key by reference: the lookup has callers elsewhere.
    black_box(AssetMap::<i64>::search as fn(&VecDeque<_>, &_) -> _);
}
