//! Clean-room models for the RE-012 dec24 wave 1 windows of node #115 (issue #3927).
//! Compiled and compared only. Type names are ours; see README.md for what each match does and does not show.
#![allow(dead_code)]
mod jem_shim;
mod join;
mod join_handle;
mod opaque;
mod sweep;
mod two_phase;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    std::hint::black_box((join::keep(), sweep::keep(), two_phase::keep()));
}
