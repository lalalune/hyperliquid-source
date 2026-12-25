//! Final crate: links the base functions with thin LTO. Compiled, never run. MIT.
mod jem;
#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;
#[no_mangle]
pub static KEEP: fn() -> usize = base::users::keep;
