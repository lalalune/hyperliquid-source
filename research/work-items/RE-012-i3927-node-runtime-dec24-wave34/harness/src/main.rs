#![allow(dead_code)]
mod download;
mod json;
mod jem_shim;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;
fn main() {
    if std::env::args().count() == 99 { return; }
    black_box(download::download as fn(_, _, _) -> _);
    black_box(download::check as fn(_, _, _) -> _);
}
