#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let mut v = std::hint::black_box(Vec::new());
    growth::push(&mut v, [0; 8]);
    std::hint::black_box(v);
}
