// SPDX-License-Identifier: MIT
//! ThinLTO root for orders.rs with the node's allocator. Never run.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
extern crate orders;
