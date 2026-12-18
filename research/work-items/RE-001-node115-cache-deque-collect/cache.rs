use std::collections::VecDeque;
use std::sync::Arc;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Row = (u64, (Arc<Vec<String>>, Arc<Vec<u64>>));
#[inline(never)]
fn collect(deque: VecDeque<Row>) -> Vec<Row> {
    deque.into_iter().collect()
}
fn main() {
    std::hint::black_box(collect as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<[Row]> as *const ());
}
