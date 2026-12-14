#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let k = hl_rsc_f_drop_lib::run_all(n)
        ^ hl_rsc_f_drop_c1::run_all(n)
        ^ hl_rsc_f_drop_c2::run_all(n)
        ^ hl_rsc_f_drop_c3::run_all(n)
        ^ hl_rsc_f_drop_c4::run_all(n)
        ^ hl_rsc_f_drop_c8::run_all(n);
    std::process::exit((k & 1) as i32);
}
