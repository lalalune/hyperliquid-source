//! Keep the set insertion specialization reachable without running it.
use std::collections::BTreeSet;
use types::Key;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(BTreeSet::<Key>::insert as *const ());
}
