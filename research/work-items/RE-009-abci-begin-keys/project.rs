#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Row(u64, [u64; 2]);
#[unsafe(no_mangle)]
pub fn project(rows: std::slice::Iter<'_, Row>) -> Vec<u64> {
    rows.map(|row| row.0).collect()
}
