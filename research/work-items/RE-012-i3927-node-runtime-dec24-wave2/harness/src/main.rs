//! Clean-room models for the RE-012 dec24 wave 2 windows of node #115 (issue #3927).
//! Compiled and compared only. Type names are ours; see README.md for what each match does and does not show.
#![allow(dead_code)]
mod fetch;
mod jem_shim;
mod join;
mod join_handle;
mod opaque;
mod open;
mod record;
mod retry;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    std::hint::black_box((join::keep(), retry::keep(), fetch::keep(), open::keep(), record::keep()));
    std::hint::black_box(dep::exercise as fn(bool));
}
