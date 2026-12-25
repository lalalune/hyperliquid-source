//! The allocator lives in another crate than the writers: before link-time optimization an allocation is then a call with two arguments.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
