#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box((model::USER_RESULT, model::IO));
    std::hint::black_box(model::reclaim as fn(_) -> _);
    std::hint::black_box(model::quota as fn(_) -> _);
    std::hint::black_box(model::first_builder as fn(_) -> _);
    std::hint::black_box(model::first_token as fn(_) -> _);
    std::hint::black_box(model::take_codes as fn(_) -> _);
    std::hint::black_box(model::TRACKER);
    std::hint::black_box(model::map_sum as fn(_) -> _);
    std::hint::black_box(model::latest as fn(_) -> _);
    std::hint::black_box(model::SCHEDULE);
    std::hint::black_box(model::REFERRERS);
}
