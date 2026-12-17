#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let map = std::collections::BTreeMap::new();
    std::hint::black_box(collect::keys(std::hint::black_box(
        &collect::Members::Tree(map.iter()),
    )));
}
