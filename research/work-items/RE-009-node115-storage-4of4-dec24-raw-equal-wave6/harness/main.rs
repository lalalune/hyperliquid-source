//! Links the route drops. Compiled and compared only, never run.
mod jem_shim;
use routes::*;
#[global_allocator]
static A: jem_shim::JemShim = jem_shim::JemShim;
fn main() {
    routes::roots();
    let db = up::open();
    up::release(db.clone());
    std::hint::black_box(up::close(up::Buffer { bytes: vec![1], rest: [1; 3] }));
    drop(std::hint::black_box(Route {
        table: Table { prefix: vec![1], db, kind: 1 }, writer: Writer::Disabled, pending: None }));
}
