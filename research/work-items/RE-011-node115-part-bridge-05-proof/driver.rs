#[global_allocator]
static ALLOCATOR: bridge_allocator::Jemalloc = bridge_allocator::Jemalloc;
#[no_mangle]
pub static COLLECT: fn(probe::WordBytes) -> Vec<u8> = probe::collect_remaining;
