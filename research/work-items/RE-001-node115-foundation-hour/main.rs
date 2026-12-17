#![allow(dead_code)]
#[path = "../../../src/node115-base/src/limited_display.rs"]
pub mod limited_display;
#[path = "../../../src/node115-base/src/time.rs"]
pub mod time;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(time::calendar_hour as *const ());
    std::hint::black_box(report as *const ());
}
fn report(s: &str) -> anyhow::Error {
    anyhow::anyhow!("bad input {s}")
}
