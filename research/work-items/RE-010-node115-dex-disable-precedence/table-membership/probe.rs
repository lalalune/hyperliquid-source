#![allow(dead_code)]
use dex_registry::registry::asset;
#[path = "../../../../src/dex-registry/src/registry/tables.rs"]
pub mod tables;
use tables::MarginTables;

#[no_mangle]
pub fn member(rows: &MarginTables<[u64; 8]>, id: u32) -> bool {
    rows.contains(id)
}

// Isolate the alloc dependency as in RE-007-node115-margin-search.
use std::collections::VecDeque;
fn isolate<'a, F: FnMut(&(u32, [u64; 8])) -> std::cmp::Ordering>(
    rows: &'a VecDeque<(u32, [u64; 8])>,
    compare: F,
) -> Result<usize, usize> {
    let f: fn(&'a VecDeque<_>, F) -> Result<usize, usize> = VecDeque::binary_search_by;
    std::hint::black_box(f)(rows, compare)
}

pub fn search(rows: &VecDeque<(u32, [u64; 8])>, key: &u32) -> Result<usize, usize> {
    isolate(rows, |r| r.0.cmp(key))
}
