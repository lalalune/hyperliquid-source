//! Tasks that own a connection. Only the machine code of their destructors is compared; nothing is run.
#![allow(unexpected_cfgs, dead_code, unused_imports)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod accept;
mod connect;
mod listen;
mod parts;
use std::hint::black_box;
fn main() {
    black_box(base::log as fn(_));
    black_box(base::book as fn(_));
    black_box(base::status as fn(_));
    black_box(base::peers as fn(_));
    black_box(base::gossip as fn(_));
    black_box(base::rings as fn(_));
    black_box(base::rows as fn(_));
    black_box(base::trees as fn(_));
    black_box(base::permits as fn(_));
    accept::users();
    parts::sockets();
    connect::users();
    listen::users();
}
