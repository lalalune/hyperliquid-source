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
    acc += hl_n6n4s2c5_lib::run_all(n);
    acc += hl_n6n4s2c6_lib::run_all(n);
    acc += hl_n6n4s2c7_lib::run_all(n);
    acc += hl_n6n4s4c5_lib::run_all(n);
    acc += hl_n6n4s4c6_lib::run_all(n);
    acc += hl_n6n4s4c7_lib::run_all(n);
    acc += hl_n6n4s6c5_lib::run_all(n);
    acc += hl_n6n4s6c6_lib::run_all(n);
    acc += hl_n6n4s6c7_lib::run_all(n);
    acc += hl_n6n4s8c5_lib::run_all(n);
    acc += hl_n6n4s8c6_lib::run_all(n);
    acc += hl_n6n4s8c7_lib::run_all(n);
    acc += hl_n6n4s12c5_lib::run_all(n);
    acc += hl_n6n4s12c6_lib::run_all(n);
    acc += hl_n6n4s12c7_lib::run_all(n);
    acc += hl_n6n7s2c5_lib::run_all(n);
    acc += hl_n6n7s2c6_lib::run_all(n);
    acc += hl_n6n7s2c7_lib::run_all(n);
    acc += hl_n6n7s4c5_lib::run_all(n);
    acc += hl_n6n7s4c6_lib::run_all(n);
    acc += hl_n6n7s4c7_lib::run_all(n);
    acc += hl_n6n7s6c5_lib::run_all(n);
    acc += hl_n6n7s6c6_lib::run_all(n);
    acc += hl_n6n7s6c7_lib::run_all(n);
    acc += hl_n6n7s8c5_lib::run_all(n);
    acc += hl_n6n7s8c6_lib::run_all(n);
    acc += hl_n6n7s8c7_lib::run_all(n);
    acc += hl_n6n7s12c5_lib::run_all(n);
    acc += hl_n6n7s12c6_lib::run_all(n);
    acc += hl_n6n7s12c7_lib::run_all(n);
    std::hint::black_box(acc);
}
