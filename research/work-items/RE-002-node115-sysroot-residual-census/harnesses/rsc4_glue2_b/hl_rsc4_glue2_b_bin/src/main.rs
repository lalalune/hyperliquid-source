#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let mut acc = 0usize;
    acc = acc.wrapping_add(hl_g2b_p::run_all(n));
    acc = acc.wrapping_add(hl_g2b_q::run_all(n));
    acc = acc.wrapping_add(hl_g2b_r::run_all(n));
    acc = acc.wrapping_add(hl_g2b_s::run_all(n));
    acc = acc.wrapping_add(hl_g2b_t::run_all(n));
    std::process::exit((acc & 1) as i32);
}
