#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Project the paths left after the caller's retained prefix.
#[no_mangle]
pub fn paths(rows: Vec<(String, u64)>, keep: usize) -> Vec<String> {
    rows.into_iter().skip(keep).map(|(path, _)| path).collect()
}
