//! Compile-only root for the offline dependency build.
pub use net_utils::rw_lock::WriterDelay;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
