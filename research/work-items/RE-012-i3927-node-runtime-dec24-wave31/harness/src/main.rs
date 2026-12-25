//! Harness of wave 31. It only keeps the functions alive; nothing here is meant to run.
#![allow(dead_code)]
mod content;
mod give;
mod jem_shim;
mod record;
mod shared;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    black_box(record::record as fn(_, _, _, _) -> _);
    black_box(record::more as fn(_, _));
    black_box(record::show as fn(_));
    black_box(content::show as fn(_));
    black_box(shared::more as fn(_));
    black_box(give::give as fn(_, _, _, _));
    black_box(give::give2 as fn(_, _));
    black_box(base::keep as fn(_));
}
