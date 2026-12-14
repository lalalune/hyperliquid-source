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
    acc += hl_n6m5s0c4_lib::run_all(n);
    acc += hl_n6m5s0c5_lib::run_all(n);
    acc += hl_n6m5s0c6_lib::run_all(n);
    acc += hl_n6m5s0c7_lib::run_all(n);
    acc += hl_n6m5s0c8_lib::run_all(n);
    acc += hl_n6m5s4c4_lib::run_all(n);
    acc += hl_n6m5s4c5_lib::run_all(n);
    acc += hl_n6m5s4c6_lib::run_all(n);
    acc += hl_n6m5s4c7_lib::run_all(n);
    acc += hl_n6m5s4c8_lib::run_all(n);
    acc += hl_n6m5s12c4_lib::run_all(n);
    acc += hl_n6m5s12c5_lib::run_all(n);
    acc += hl_n6m5s12c6_lib::run_all(n);
    acc += hl_n6m5s12c7_lib::run_all(n);
    acc += hl_n6m5s12c8_lib::run_all(n);
    acc += hl_n6mas0c5_lib::run_all(n);
    acc += hl_n6mas0c6_lib::run_all(n);
    acc += hl_n6mas0c7_lib::run_all(n);
    acc += hl_n6mas0c8_lib::run_all(n);
    acc += hl_n6mas4c5_lib::run_all(n);
    acc += hl_n6mas4c6_lib::run_all(n);
    acc += hl_n6mas4c7_lib::run_all(n);
    acc += hl_n6mas4c8_lib::run_all(n);
    acc += hl_n6mas12c7_lib::run_all(n);
    acc += hl_n6mas12c8_lib::run_all(n);
    std::hint::black_box(acc);
}
