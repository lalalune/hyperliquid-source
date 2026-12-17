#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let acc = hl_ev6c_c1::run_all(n) ^ hl_ev6c_c2::run_all(n) ^ hl_ev6c_c3::run_all(n) ^ hl_ev6c_c4::run_all(n) ^ hl_ev6c_c6::run_all(n) ^ hl_ev6c_c8::run_all(n) ^ hl_ev6c_c16::run_all(n) ^ hl_ev6c_c2n::run_all(n) ^ hl_ev6c_c4n::run_all(n);
    std::process::exit((acc & 1) as i32);
}
