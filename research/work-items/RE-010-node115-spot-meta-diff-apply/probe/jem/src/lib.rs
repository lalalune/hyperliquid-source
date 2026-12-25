//! The node allocator, in a crate of its own: in the application crate it changes the codegen-unit split.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
