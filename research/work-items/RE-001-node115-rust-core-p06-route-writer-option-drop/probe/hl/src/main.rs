//! Keeps the probe functions. It is compiled, never run.
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
#[inline(never)]
pub fn opaque(p: *const u8) {
    if black_box(p as usize) == 1 {
        panic!()
    }
}

fn main() {
    black_box(base::metrics::f0 as *const ());
    black_box(base::records::f0 as *const ());
    black_box(base::records::create as *const ());
    black_box(evm::routes::route_drops as *const ());
    black_box(evm::buffers::buffer_drops as *const ());
}
