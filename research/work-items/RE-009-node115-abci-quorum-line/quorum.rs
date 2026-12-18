use primitive_types::H256;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
struct Quorum {
    height: u64,
    d: H256,
}

#[derive(Serialize)]
struct Hashes {
    height: u64,
    abci_digest: H256,
    exchange_abci_hash: H256,
}

fn main() {
    black_box(Quorum::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const ());
    black_box(Hashes::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const ());
    black_box(Vec::<u64>::reserve as *const ());
}

const _: () = {
    assert!(size_of::<Quorum>() == 40);
    assert!(std::mem::offset_of!(Quorum, height) == 32);
    assert!(std::mem::offset_of!(Quorum, d) == 0);
};
