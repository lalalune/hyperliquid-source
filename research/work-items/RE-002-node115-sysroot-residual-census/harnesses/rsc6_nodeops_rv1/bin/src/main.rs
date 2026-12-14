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
    acc += hl_n6r1::run_all(n);
    acc += hl_n6r2::run_all(n);
    acc += hl_n6r16::run_all(n);
    std::hint::black_box(acc);
}
