#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let acc = hl_ev6h_hs2::run_all(n) ^ hl_ev6h_hm2::run_all(n) ^ hl_ev6h_hb2::run_all(n) ^ hl_ev6h_hs3::run_all(n) ^ hl_ev6h_hm3::run_all(n) ^ hl_ev6h_hb3::run_all(n);
    std::process::exit((acc & 1) as i32);
}
