use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
fn main() { std::hint::black_box(l1map_row128_from_vec::roots()); }
