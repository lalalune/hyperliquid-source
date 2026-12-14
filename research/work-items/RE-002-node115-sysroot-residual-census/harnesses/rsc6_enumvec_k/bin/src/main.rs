#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let acc = hl_ev6k_kb3::run_all(n) ^ hl_ev6k_kb4::run_all(n) ^ hl_ev6k_kb6::run_all(n) ^ hl_ev6k_kb8::run_all(n) ^ hl_ev6k_ke3::run_all(n) ^ hl_ev6k_ke4::run_all(n) ^ hl_ev6k_ke6::run_all(n) ^ hl_ev6k_ke8::run_all(n) ^ hl_ev6k_kg3::run_all(n) ^ hl_ev6k_kg4::run_all(n) ^ hl_ev6k_kg6::run_all(n) ^ hl_ev6k_kg8::run_all(n) ^ hl_ev6k_kh3::run_all(n) ^ hl_ev6k_kh4::run_all(n) ^ hl_ev6k_kh6::run_all(n) ^ hl_ev6k_kh8::run_all(n) ^ hl_ev6k_kr3::run_all(n) ^ hl_ev6k_kr4::run_all(n) ^ hl_ev6k_kr6::run_all(n) ^ hl_ev6k_kr8::run_all(n) ^ hl_ev6k_kv3::run_all(n) ^ hl_ev6k_kv4::run_all(n) ^ hl_ev6k_kv6::run_all(n) ^ hl_ev6k_kv8::run_all(n);
    std::process::exit((acc & 1) as i32);
}
