#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

pub mod failure;
pub mod names;
pub mod num;
