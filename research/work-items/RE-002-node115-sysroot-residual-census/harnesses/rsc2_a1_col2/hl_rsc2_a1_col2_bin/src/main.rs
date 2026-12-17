#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let acc = hl_rsc2_a1_col2_lib::run_all(n).wrapping_add(hl_rsc2_a1_col2_lib2::run_all(n));
    std::process::exit((acc & 1) as i32);
}
