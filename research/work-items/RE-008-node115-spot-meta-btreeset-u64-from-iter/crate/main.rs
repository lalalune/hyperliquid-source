use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
fn main() { std::hint::black_box(btreeset_u64_from_iter::roots()); }
