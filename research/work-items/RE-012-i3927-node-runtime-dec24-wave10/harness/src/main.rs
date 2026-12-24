//! Clean-room model for the RE-012 dec24 wave 10 window of node #115 (issue #3927).
//! Compiled and compared only; the program is never run. Type and method names are ours.
#![allow(dead_code)]
use std::hint::black_box;

mod firewall;
mod jem_shim;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    black_box((
        firewall::Firewall::check as fn(_, _, _, _, _),
        firewall::Firewall::blocked as fn(_, _) -> _,
    ));
}
