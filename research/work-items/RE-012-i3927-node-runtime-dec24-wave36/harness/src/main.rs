#![allow(dead_code)]
mod changes;
mod jem_shim;
mod refs;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;
fn main() {
    if std::env::args().count() == 99 { return; }
    refs::refs();
    refs::chains(black_box(&[]), black_box(&[]), black_box(&mut [0; 30]));
    black_box(changes::differences::<base::Address, base::Address> as fn(_, _) -> _);
}
