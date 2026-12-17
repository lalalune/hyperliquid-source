#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    hl_dfaa1::run_all(n);
    hl_dfaa2::run_all(n);
    hl_dfaa3::run_all(n);
    hl_dfaa4::run_all(n);
    hl_dfaa5::run_all(n);
    hl_dfaa6::run_all(n);
}
