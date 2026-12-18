use std::error::Error;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use jsonrpsee_types::ErrorObjectOwned;
#[no_mangle]
pub fn erase(x: &ErrorObjectOwned) -> &dyn Error { x }
fn main() {
    std::hint::black_box(erase as *const ());
}
