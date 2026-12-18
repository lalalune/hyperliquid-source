use base::{ReplayMap, Row};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn materialize(rows: Vec<Row>) -> ReplayMap {
    ReplayMap::from_rows(rows)
}
#[unsafe(no_mangle)]
pub fn collect(rows: Vec<Row>) -> ReplayMap {
    materialize(rows)
}
