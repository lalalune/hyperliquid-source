#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    std::hint::black_box(&hash::DYNAMIC);
    std::hint::black_box(&hash::ACCESS);
    std::hint::black_box(&hash::BLOB);
    std::hint::black_box(&hash::AUTHORIZED);
    std::hint::black_box(&hash::SIGNED_DYNAMIC);
    std::hint::black_box(&hash::SIGNED_ACCESS);
    std::hint::black_box(&hash::SIGNED_BLOB);
    std::hint::black_box(&hash::SIGNED_AUTHORIZED);
}
