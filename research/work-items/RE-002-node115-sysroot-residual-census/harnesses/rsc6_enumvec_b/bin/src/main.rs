#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let acc = hl_ev6b_l1m::run_all(n) ^ hl_ev6b_l2m::run_all(n) ^ hl_ev6b_l3m::run_all(n) ^ hl_ev6b_l4m::run_all(n) ^ hl_ev6b_l8m::run_all(n) ^ hl_ev6b_l2n::run_all(n) ^ hl_ev6b_l4n::run_all(n);
    std::process::exit((acc & 1) as i32);
}
