#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let acc = hl_ev6n_nx3::run_all(n) ^ hl_ev6n_nx4::run_all(n) ^ hl_ev6n_nx5::run_all(n) ^ hl_ev6n_nx6::run_all(n) ^ hl_ev6n_nx8::run_all(n) ^ hl_ev6n_nq3::run_all(n) ^ hl_ev6n_nq4::run_all(n) ^ hl_ev6n_nq5::run_all(n) ^ hl_ev6n_nq6::run_all(n) ^ hl_ev6n_nq8::run_all(n);
    std::process::exit((acc & 1) as i32);
}
