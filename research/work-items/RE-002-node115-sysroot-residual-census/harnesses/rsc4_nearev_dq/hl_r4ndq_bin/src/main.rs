#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let acc = hl_r4ndq_p1::run_all(n) ^ hl_r4ndq_p2::run_all(n) ^ hl_r4ndq_p16::run_all(n) ^ hl_r4ndq_q1::run_all(n) ^ hl_r4ndq_q2::run_all(n) ^ hl_r4ndq_q16::run_all(n);
    std::process::exit((acc & 1) as i32);
}
