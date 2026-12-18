//! Upstream crate (project-authored, MIT): the global allocator, as in node 115 (prefixed jemalloc).
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
