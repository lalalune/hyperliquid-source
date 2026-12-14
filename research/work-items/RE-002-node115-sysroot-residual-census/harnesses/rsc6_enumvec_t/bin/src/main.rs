#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let acc = hl_ev6t_ta2::run_all(n) ^ hl_ev6t_ta4::run_all(n) ^ hl_ev6t_ta16::run_all(n) ^ hl_ev6t_tb2::run_all(n) ^ hl_ev6t_tb4::run_all(n) ^ hl_ev6t_tb16::run_all(n) ^ hl_ev6t_tc2::run_all(n) ^ hl_ev6t_tc4::run_all(n) ^ hl_ev6t_tc16::run_all(n);
    std::process::exit((acc & 1) as i32);
}
