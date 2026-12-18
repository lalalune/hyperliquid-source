#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    use std::hint::black_box;
    black_box(&hash::BLOB);
    black_box(&hash::AUTH);
    black_box(&hash::RLP_BLOB);
    black_box(&hash::RLP_AUTH);
    black_box(&hash::HASH_BLOB);
    black_box(&hash::HASH_AUTH);
}
