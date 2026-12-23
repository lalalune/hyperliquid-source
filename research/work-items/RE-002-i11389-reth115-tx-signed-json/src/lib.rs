#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[path = "both.rs"]
mod bound;
pub mod decode;
#[cfg(feature = "encode")]
pub mod encode;
mod tail;
#[cfg(feature = "reth115")]
pub mod reth115;
