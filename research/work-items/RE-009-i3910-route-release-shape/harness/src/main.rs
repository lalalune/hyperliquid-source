#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use rt::{dbm, routes};
fn main() {
    routes::roots();
    let d = dbm::open();
    dbm::release(d.clone());
    let r: routes::Route<5> = routes::Route { table: routes::Table { prefix: vec![1], db: d, kind: 1 }, writer: routes::Writer::Disabled, pending: None };
    black_box(r.table.kind);
    drop(black_box(r));
}
