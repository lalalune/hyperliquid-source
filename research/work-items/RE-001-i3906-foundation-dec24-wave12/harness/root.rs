//! Final crate: links the function with thin LTO. Compiled, never run. MIT.
mod jem;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;
#[no_mangle]
pub extern "C" fn probe(f: &base::fodname::Fod) {
    let _ = black_box(f.age());
    drop(black_box(std::collections::BTreeSet::<String>::new()));
}
