//! Final crate: links the functions with thin LTO. Compiled, never run. MIT.
mod jem;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;
#[no_mangle]
pub extern "C" fn probe(name: &str, c: constants::Chain) {
    base::crit_msg::configure(c, name);
}
