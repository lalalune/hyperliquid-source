//! Table conversions of the info replies, node #115.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod fees;
pub mod map;
pub mod outcomes;
pub mod positions;
fn main() {
    std::hint::black_box(fees::reply as fn(&fees::Schedule) -> fees::Reply);
    std::hint::black_box(outcomes::rows as fn(&[outcomes::Pair], &outcomes::Zst, &outcomes::Meta) -> Vec<outcomes::Row>);
    std::hint::black_box(positions::rows as *const ());
    std::hint::black_box(positions::both as *const ());
    std::hint::black_box(positions::step());
}
