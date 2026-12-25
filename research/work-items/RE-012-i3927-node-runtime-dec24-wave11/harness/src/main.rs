//! Clean-room model for the RE-012 dec24 wave 11 window of node #115 (issue #3927).
//! Compiled and compared only; the program is never run. Type and method names are ours.
#![allow(dead_code)]
use std::hint::black_box;

mod jem_shim;
mod tracker;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

/// Two callers keep the loader out of line; #115 has four.
#[inline(never)]
fn loads() -> bool {
    tracker::node_config().is_ok()
}
#[inline(never)]
fn fails() -> bool {
    tracker::node_config().is_err()
}

fn main() {
    black_box((loads as fn() -> _, fails as fn() -> _, tracker::read as fn(_) -> _));
}
