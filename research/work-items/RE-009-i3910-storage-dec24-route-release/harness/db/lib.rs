//! Database handle of a route: a crate of its own, so its release is called through the GOT as in node #115.
mod jem_shim;

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

use std::sync::Arc;

pub struct Db {
    pub path: Vec<u8>,
    pub env: Box<dyn Send + Sync>,
}

#[inline(never)]
pub fn release(db: Arc<Db>) {
    drop(db)
}
