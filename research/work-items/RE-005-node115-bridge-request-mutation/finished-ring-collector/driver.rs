#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(collect::linearize(std::hint::black_box(
        std::collections::VecDeque::new().into_iter(),
    )));
}
