#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let mut acc = 0;
    acc += hl_n5ra_lib::run_all(n);
    acc += hl_n5rb_lib::run_all(n);
    acc += hl_n5rc_lib::run_all(n);
    hl_n5rs_lib::run_all(n);
    std::hint::black_box(acc);
}
