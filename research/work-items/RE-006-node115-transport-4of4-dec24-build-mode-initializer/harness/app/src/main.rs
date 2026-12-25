//! Keeps the cell of the build mode text, and with it the initializer.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(base::build_mode::cached_arguments());
}
