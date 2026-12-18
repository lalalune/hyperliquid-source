// Calls the probe so the visitor is compiled into this binary. Nothing here is run.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(eth::read(std::hint::black_box(b"x")));
}
