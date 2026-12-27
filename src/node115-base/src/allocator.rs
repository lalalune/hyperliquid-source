//! The global allocator of the node program.
//!
//! Node #115 reaches exactly the six `_rjem_` functions that this allocator calls through `.got` slots, such as
//! `_rjem_malloc` at `0x6355830` through `0x64df480`. Its `__rust_alloc`, `__rust_dealloc` and `__rust_realloc`
//! (`0x15cebb0`, `0x15cebe0`, `0x15cec00`) stand among the code of `base`: the closest first-party functions before and
//! after them name `base/src/crit_msg.rs` (`0x15a6680`) and `base/src/lazy_mutex.rs` (`0x15d2ed0`). The uses that are
//! not inlined go through `.got`. Declared in the binary crate, the allocator is called directly instead.

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
