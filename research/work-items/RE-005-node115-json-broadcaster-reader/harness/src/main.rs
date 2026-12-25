#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let b = std::hint::black_box("");
    let _ = std::hint::black_box(json_broadcaster_115::one(b).is_ok());
    let _ = std::hint::black_box(json_broadcaster_115::many(b).is_ok());
    let _ = std::hint::black_box(json_broadcaster_115::hashes(b).is_ok());
}
