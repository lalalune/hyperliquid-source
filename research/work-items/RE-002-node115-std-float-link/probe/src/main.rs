use std::hint::black_box;
use std::time::Duration;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let val = black_box(12.34f64);
    let span = black_box(Duration::from_secs_f64(val));
    black_box(format!("{val:.5} {val:e} {val:?} {span:?}"));
}
