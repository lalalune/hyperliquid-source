#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let mut n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    n += hl_nhk_nmd::run_all(n);
    n += hl_nhk_nmb::run_all(n);
    n += hl_nhk_cs::run_all(n);
    n += hl_nhk_oe::run_all(n);
    n += hl_nhk_nm::run_all(n);
    n += hl_nhk_bf::run_all(n);
    n += hl_nhk_rv::run_all(n);
    n += hl_nhk_b2::run_all(n);
    std::hint::black_box(n);
}
