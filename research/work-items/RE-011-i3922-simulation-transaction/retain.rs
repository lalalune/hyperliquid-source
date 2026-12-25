#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(authorize::signed as *const ());
    std::hint::black_box(authorize::count as *const ());
}
