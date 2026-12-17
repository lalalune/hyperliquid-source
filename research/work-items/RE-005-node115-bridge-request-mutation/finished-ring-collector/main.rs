#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(collect::extra::linearize(std::hint::black_box(
        Default::default(),
    )));
    std::hint::black_box(collect::promote(std::hint::black_box(Default::default())));
}
