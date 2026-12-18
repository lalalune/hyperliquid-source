#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(&**v30::SECP256K1);
    std::hint::black_box(&**v31::SECP256K1);
}
