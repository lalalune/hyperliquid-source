#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    hl_l6d_d1::run_all(n);
    hl_l6d_d2::run_all(n);
    hl_l6d_d3::run_all(n);
    hl_l6d_d4::run_all(n);
    hl_l6d_d5::run_all(n);
    hl_l6d_d6::run_all(n);
}
