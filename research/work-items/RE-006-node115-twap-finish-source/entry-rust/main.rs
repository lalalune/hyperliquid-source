#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
extern crate tree;
fn main() {
    std::hint::black_box(tree::insert as fn(&mut _, _, _) -> _);
}
