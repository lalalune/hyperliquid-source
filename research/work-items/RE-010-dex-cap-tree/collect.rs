//! RE-010 #3920. Isolate the Small to Large conversion on the cap map.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(caller::tree as *const ());
}

pub mod caller {
    use std::collections::{BTreeMap, VecDeque};

    pub fn ring(rows: VecDeque<(u64, u64)>) -> Vec<(u64, u64)> {
        rows.into_iter().collect()
    }

    pub fn tree(rows: VecDeque<(u64, u64)>) -> BTreeMap<u64, u64> {
        rows.into_iter().collect()
    }

    // See RE-001-node115-alloc-unit-split. The probe script adds the two
    // reserve users and the module-size control here, before the closing brace.
}
