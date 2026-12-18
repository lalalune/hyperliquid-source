#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
pub struct AbciContextMeta {
    hardfork_version: u64,
    initial_height: u64,
    height: u64,
    scheduled_freeze_height: Option<u64>,
    consensus_time: NaiveDateTime,
    wall_clock_time: NaiveDateTime,
}
fn main() {
    std::hint::black_box(rmp_serde::to_vec_named::<AbciContextMeta> as *const ());
}
