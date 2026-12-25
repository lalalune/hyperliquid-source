//! Tasks that own a connection. Only the machine code of their destructors is compared; nothing is run.
#![allow(unexpected_cfgs, dead_code, unused_imports)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
fn main() {
    black_box(base::log as fn(_));
    black_box(base::seen as fn(_));
    black_box(base::table as fn(_));
    black_box(base::payload as fn(_));
    black_box(base::cache as fn(_));
    black_box(base::permits as fn(_));
    black_box(base::events as fn(_));
    tasks::users();
}
