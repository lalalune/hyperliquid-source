//! RE-007. Keep the actual alloc monomorphization addressable for comparison.
#![allow(dead_code)]

#[path = "../../../src/clearinghouse/src/margin_tiers.rs"]
mod margin_tiers;
#[path = "../../../src/clearinghouse/src/margin_resolver.rs"]
mod margin_resolver;

use margin_resolver::StoredTable;
use std::cmp::Ordering;
use std::collections::VecDeque;

fn search<'a, T, F: FnMut(&T) -> Ordering>(
    rows: &'a VecDeque<T>,
    compare: F,
) -> Result<usize, usize> {
    let by: fn(&'a VecDeque<T>, F) -> Result<usize, usize> = VecDeque::binary_search_by;
    std::hint::black_box(by)(rows, compare)
}

pub fn find(rows: &VecDeque<(u32, StoredTable)>, id: &u32) -> Result<usize, usize> {
    search(rows, |(key, _)| key.cmp(id))
}
