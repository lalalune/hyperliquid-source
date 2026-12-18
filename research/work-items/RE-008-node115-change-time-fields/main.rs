#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(cons::change as *const ());
    std::hint::black_box(cons::client as *const ());
    std::hint::black_box(cons::j1 as *const ());
    std::hint::black_box(cons::j3 as *const ());
}
