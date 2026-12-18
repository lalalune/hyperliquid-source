#![allow(dead_code)]
use std::collections::BTreeMap;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

include!("error.rs");

#[repr(C)]
struct Row {
    prefix: [u64; 3],
    count: u64,
}

const LIMIT: u64 = 10_000;

#[inline(never)]
fn bounded(rows: &[Row]) -> Result<Vec<&Row>, Error> {
    rows.iter()
        .map(|r| if r.count > LIMIT { Err(Error::TooLong) } else { Ok(r) })
        .collect()
}

fn main() {
    std::hint::black_box(bounded as *const ());
}
