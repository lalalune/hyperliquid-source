#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub fn keep() {}

/// Stand-ins for two callees that the node reaches through the global offset table.
#[inline(never)]
#[no_mangle]
pub fn ob_release(e: *mut u64) {
    if std::hint::black_box(e as usize) == 1 {
        panic!("release")
    }
}
#[inline(never)]
#[no_mangle]
pub fn ob_dex_positions_m(out: *mut [u64; 3], meta: *const u8, asset: usize, ex: *const u8) {
    if std::hint::black_box((out, meta, asset, ex)).2 == 1 {
        panic!("positions")
    }
}
