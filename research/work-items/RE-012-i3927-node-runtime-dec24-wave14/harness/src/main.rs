//! Clean-room model for the RE-012 dec24 wave 14 windows of node #115 (issue #3927).
//! Compiled and compared only; the program is never run. Type and function names are ours.
#![allow(dead_code)]
use std::hint::black_box;

mod jem_shim;
mod l1_map;
mod lists;
mod users;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    black_box((
        users::user_a as *const (),
        users::user_b as *const (),
        lists::active as *const (),
        lists::pairs as *const (),
    ));
}
