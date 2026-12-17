#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let out = pfm::bounded_debug_fields(std::hint::black_box(true), std::hint::black_box(0.5), std::hint::black_box(7));
    std::hint::black_box(&out);
}
