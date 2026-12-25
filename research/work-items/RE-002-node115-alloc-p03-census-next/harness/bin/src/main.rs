#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    std::hint::black_box(hl_n5mcs_lib::run_all(n));
    std::hint::black_box(hl_n5mma_lib::run_all(n));
    std::hint::black_box(hl_n5mmb_lib::run_all(n));
}
