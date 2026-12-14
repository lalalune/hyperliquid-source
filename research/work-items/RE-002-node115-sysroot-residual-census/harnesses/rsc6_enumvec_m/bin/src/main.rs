#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let acc = hl_ev6m_me7::run_all(n) ^ hl_ev6m_me8::run_all(n) ^ hl_ev6m_me10::run_all(n) ^ hl_ev6m_mh7::run_all(n) ^ hl_ev6m_mh8::run_all(n) ^ hl_ev6m_mh10::run_all(n);
    std::process::exit((acc & 1) as i32);
}
