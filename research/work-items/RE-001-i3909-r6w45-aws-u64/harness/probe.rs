// MIT; build only, never executed by replay.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let input = std::env::args().nth(1).unwrap_or_default();
    std::hint::black_box(rmp_serde::from_slice::<global_constants::AwsName>(input.as_bytes())).ok();
}
