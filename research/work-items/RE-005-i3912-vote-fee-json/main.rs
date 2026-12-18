use family_b::misc::NewFeeSchedule;
fn parse(s: &str) -> serde_json::Result<NewFeeSchedule> {
    serde_json::from_str(s)
}
fn main() {
    std::hint::black_box(parse as fn(&str) -> _);
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
