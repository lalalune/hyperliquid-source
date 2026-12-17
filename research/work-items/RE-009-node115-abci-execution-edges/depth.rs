#![forbid(unsafe_code)]
#[path = "../../../src/node115-abci/src/engine/block_depth.rs"]
mod block_depth;
pub use block_depth::block_execution_depth;
use std::{cell::Cell, thread::LocalKey};

// Force emission of the thread_local! initializer callback and Drop implementation.
#[inline(never)]
pub fn key() -> LocalKey<Cell<u64>> {
    block_depth::DEPTH
}
pub fn scope(mode: u32) -> impl Drop {
    block_depth::BlockScope::enter(mode).unwrap()
}
