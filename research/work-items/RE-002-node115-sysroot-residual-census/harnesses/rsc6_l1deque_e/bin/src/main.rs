#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    hl_l6e_e1::run_all(n);
    hl_l6e_e2::run_all(n);
    hl_l6e_e3::run_all(n);
    hl_l6e_e4::run_all(n);
    hl_l6e_e5::run_all(n);
    hl_l6e_e6::run_all(n);
}
