#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let mut acc = 0;
    acc += hl_n6ps0c2_lib::run_all(n);
    acc += hl_n6ps0c4_lib::run_all(n);
    acc += hl_n6ps0c5_lib::run_all(n);
    acc += hl_n6ps0c6_lib::run_all(n);
    acc += hl_n6ps0c7_lib::run_all(n);
    acc += hl_n6ps0c8_lib::run_all(n);
    acc += hl_n6ps4c2_lib::run_all(n);
    acc += hl_n6ps4c4_lib::run_all(n);
    acc += hl_n6ps4c5_lib::run_all(n);
    acc += hl_n6ps4c6_lib::run_all(n);
    acc += hl_n6ps4c7_lib::run_all(n);
    acc += hl_n6ps4c8_lib::run_all(n);
    acc += hl_n6ps12c2_lib::run_all(n);
    acc += hl_n6ps12c4_lib::run_all(n);
    acc += hl_n6ps12c5_lib::run_all(n);
    acc += hl_n6ps12c6_lib::run_all(n);
    acc += hl_n6ps12c7_lib::run_all(n);
    acc += hl_n6ps12c8_lib::run_all(n);
    std::hint::black_box(acc);
}
