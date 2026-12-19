#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(model::load as fn(_) -> _);
    std::hint::black_box(model::load_ring as fn(_) -> _);
    std::hint::black_box(model::map_sum as fn(_) -> _);
    std::hint::black_box(model::latest as fn(_) -> _);
    std::hint::black_box(model::SCHEDULE);
    std::hint::black_box(model::REFERRERS);
}
