//! Final crate: links the function with thin LTO. Compiled, never run. MIT.
mod jem;
#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;
#[no_mangle]
pub static KEEP: fn() -> usize = up::keep;
