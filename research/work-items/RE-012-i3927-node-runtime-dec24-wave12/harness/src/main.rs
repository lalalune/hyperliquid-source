//! Clean-room model for the RE-012 dec24 wave 12 windows of node #115 (issue #3927).
//! Compiled and compared only; the program is never run. Type and method names are ours.
#![allow(dead_code)]
use std::hint::black_box;

mod jem_shim;
mod message;
mod routing;
mod start;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

#[inline(never)]
fn sink(x: message::Outer) {
    black_box(&x);
}
#[inline(never)]
fn sink_boxed(x: Option<Box<message::Outer>>) {
    black_box(&x);
}

fn main() {
    black_box((sink as fn(_), sink_boxed as fn(_), start::route as fn(_, _) -> _));
}
