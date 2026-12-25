//! Final crate: links the function with thin LTO. Compiled, never run. MIT.
mod jem;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;
#[no_mangle]
pub extern "C" fn probe(f: &str) {
    base::production::set_logs_aside(f);
    base::production::drops();
    base::production::drops2();
    black_box(base::production::keep());
}
