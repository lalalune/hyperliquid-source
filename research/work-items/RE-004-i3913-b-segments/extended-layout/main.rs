#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(node115_fee_segments::sum as fn(_, _, _) -> _);
    std::hint::black_box(node115_fee_segments::sum_extended as fn(_, _, _) -> _);
}
