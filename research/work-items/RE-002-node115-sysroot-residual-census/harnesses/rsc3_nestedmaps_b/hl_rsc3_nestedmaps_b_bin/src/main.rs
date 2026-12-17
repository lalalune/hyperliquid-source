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
    acc = acc.wrapping_add(hl_rsc3_nmb_a::run_all(n));
    acc = acc.wrapping_add(hl_rsc3_nmb_af::run_all(n));
    acc = acc.wrapping_add(hl_rsc3_nmb_b::run_all(n));
    acc = acc.wrapping_add(hl_rsc3_nmb_bf::run_all(n));
    acc = acc.wrapping_add(hl_rsc3_nmb_ab::run_all(n));
    acc = acc.wrapping_add(hl_rsc3_nmb_c::run_all(n));
    acc = acc.wrapping_add(hl_rsc3_nmb_d::run_all(n));
    acc = acc.wrapping_add(hl_rsc3_nmb_df::run_all(n));
    acc = acc.wrapping_add(hl_rsc3_nmb_d2::run_all(n));
    acc = acc.wrapping_add(hl_rsc3_nmb_e::run_all(n));
    acc = acc.wrapping_add(hl_rsc3_nmb_r8::run_all(n));
    acc = acc.wrapping_add(hl_rsc3_nmb_s4::run_all(n));
    std::process::exit((acc & 1) as i32);
}
