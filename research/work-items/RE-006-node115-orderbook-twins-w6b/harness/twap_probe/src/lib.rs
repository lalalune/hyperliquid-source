//! ThinLTO cdylib probe for `0x5a124d0` and `0x5a12b50`. Compiled with `-C linker=true`, never run. MIT.
#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

#[no_mangle]
pub static KEEP_TWAP: fn() -> usize = l1_twap::keep;
