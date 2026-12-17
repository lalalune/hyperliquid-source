#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let mut n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    n += hl_evr1_a::run_all(n);
    n += hl_evr1_b::run_all(n);
    n += hl_evr1_c::run_all(n);
    n += hl_evr1_d::run_all(n);
    n += hl_evr1_e::run_all(n);
    n += hl_evr1_f::run_all(n);
    std::hint::black_box(n);
}
