#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let mut k = hl_egrv3a_lib::run_all(n);
    k += hl_egrv3b_lib::run_all(k);
    k += hl_egrv3c_lib::run_all(k);
    std::hint::black_box(k);
}
