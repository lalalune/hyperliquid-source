#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    use std::hint::black_box;
    black_box(&left::AUTH_LEFT);
    black_box(&middle::AUTH_MIDDLE);
    black_box(&right::AUTH_RIGHT);
    black_box(&left::BLOB_CONTROL);
    black_box(&middle::TRAIT_CONTROL);
    black_box(&right::ACCESS_CONTROL);
    black_box(&solo::AUTH_SOLO);
    black_box(&first::BLOB_FIRST);
    black_box(&first::TRAIT_FIRST);
    black_box(&second::BLOB_SECOND);
    black_box(&second::TRAIT_SECOND);
}
