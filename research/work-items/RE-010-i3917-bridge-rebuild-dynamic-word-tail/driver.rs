//! Static reachability only; never execute the unresolved allocator imports.
#[global_allocator]
static ALLOC: bridge_allocator::Jemalloc = bridge_allocator::Jemalloc;
#[no_mangle]
pub static APPEND_BRIDGE_BYTES: fn(&mut Vec<[u8;32]>, &[u8]) = bridge_tail::append_dynamic_bytes;
