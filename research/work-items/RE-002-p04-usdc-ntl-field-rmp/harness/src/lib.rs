#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

pub mod state;
mod scale;
pub mod filler;
