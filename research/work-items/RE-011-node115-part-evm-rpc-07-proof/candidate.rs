extern crate jem_shim;
#[path = "../../../src/node115-storage-key-builder/owned.rs"]
mod storage;
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

#[inline(never)]
fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

fn main() {
    std::hint::black_box(storage::encode_storage_key as fn(&Vec<u8>, &storage::SlotKey) -> Vec<u8>);
    std::hint::black_box(join as fn(&[Vec<u8>]) -> Vec<u8>);
}
