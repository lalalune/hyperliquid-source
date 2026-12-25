#![allow(dead_code)]
mod alert;
mod changes;
mod jem_shim;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;
fn main() {
    if std::env::args().count() == 99 { return; }
    black_box(alert::firewall_alert as fn(_, _, _, _));
    black_box(alert::other as fn(_, _));
}
