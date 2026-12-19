#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    header_probe::retain();
    header_probe::drops();
    std::hint::black_box(header_probe::requests as *const ());
    std::hint::black_box(header_probe::extension as *const ());
    std::hint::black_box(header_probe::json as *const ());
    std::hint::black_box(header_probe::field as *const ());
}
