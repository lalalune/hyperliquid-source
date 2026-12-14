#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    std::process::exit(((hl_rsc2_c_qs3_k12n4::run_all(n) ^ hl_rsc2_c_qs3_k16n5::run_all(n)) & 1) as i32);
}
