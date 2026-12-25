//! Clean-room model for the RE-012 dec24 wave 5 windows of node #115 (issue #3927).
//! Compiled and compared only. Type names are ours; see README.md for what the match does and does not show.
#![allow(dead_code)]
mod jem_shim;
mod opaque;
mod sender;
mod startup;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    std::hint::black_box((startup::keep(), sender::keep(), dep::exercise as fn(bool), dep::lock_glue(), dep::chan as fn() -> usize));
}
