#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
include!("driver.rs");
