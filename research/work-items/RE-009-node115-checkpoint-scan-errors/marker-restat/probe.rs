#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let path = std::hint::black_box(std::path::Path::new("."));
    assert!(adapter::directory(path));
    assert!(!adapter::regular(path));
}
