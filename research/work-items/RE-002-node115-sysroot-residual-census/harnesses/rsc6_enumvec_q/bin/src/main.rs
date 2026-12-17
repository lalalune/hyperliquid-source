#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let acc = hl_ev6q_qe7::run_all(n) ^ hl_ev6q_qe8::run_all(n) ^ hl_ev6q_qe10::run_all(n) ^ hl_ev6q_qe12::run_all(n) ^ hl_ev6q_qh7::run_all(n) ^ hl_ev6q_qh8::run_all(n) ^ hl_ev6q_qh10::run_all(n) ^ hl_ev6q_qh12::run_all(n) ^ hl_ev6q_qx7::run_all(n) ^ hl_ev6q_qx8::run_all(n) ^ hl_ev6q_qx10::run_all(n) ^ hl_ev6q_qx12::run_all(n);
    std::process::exit((acc & 1) as i32);
}
