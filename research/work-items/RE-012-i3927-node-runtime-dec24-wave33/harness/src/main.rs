//! Harness of wave 33. It only keeps the functions alive; nothing here is meant to run.
#![allow(dead_code)]
mod jem_shim;
mod types;
mod users;
mod whole;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    black_box(base::arcs as fn(_, _, _));
    black_box(users::caches as fn(_, _, _));
    black_box(users::tables as fn(_, _, _, _));
    black_box(users::parts as fn(_, _, _));
    black_box(users::maps as fn(_, _, _, _));
    black_box(users::deques as fn(_, _, _, _));
    black_box(users::plain as fn(_, _, _, _) -> _);
    black_box(users::rows as fn(_, _, _, _, _) -> _);
    black_box(whole::keep as fn(_));
    black_box(whole::keep2 as fn(_, &mut _));
}
