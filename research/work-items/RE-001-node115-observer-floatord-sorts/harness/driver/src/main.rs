#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(stats::observer::ObserverStats::record as fn(&mut stats::observer::ObserverStats, u64, f64, fn() -> chrono::NaiveDateTime) -> Option<stats::observer::Report>);
    std::hint::black_box(stats::observer::deadline as fn(_, _) -> _);
}
