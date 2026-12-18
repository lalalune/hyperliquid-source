#[inline(always)]
pub fn order<V>(rows: &mut [(u64, V)]) {
    rows.sort_by_key(|row| row.0);
}
pub fn order_three(rows: &mut [(u64, [u64; 3])]) {
    order(rows)
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
