#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let acc = hl_ev6o_oa1::run_all(n) ^ hl_ev6o_oa2::run_all(n) ^ hl_ev6o_oa4::run_all(n) ^ hl_ev6o_oa16::run_all(n) ^ hl_ev6o_ob1::run_all(n) ^ hl_ev6o_ob2::run_all(n) ^ hl_ev6o_ob4::run_all(n) ^ hl_ev6o_ob16::run_all(n) ^ hl_ev6o_oc1::run_all(n) ^ hl_ev6o_oc2::run_all(n) ^ hl_ev6o_oc4::run_all(n) ^ hl_ev6o_oc16::run_all(n) ^ hl_ev6o_od1::run_all(n) ^ hl_ev6o_od2::run_all(n) ^ hl_ev6o_od4::run_all(n) ^ hl_ev6o_od16::run_all(n) ^ hl_ev6o_oe1::run_all(n) ^ hl_ev6o_oe2::run_all(n) ^ hl_ev6o_oe4::run_all(n) ^ hl_ev6o_oe16::run_all(n);
    std::process::exit((acc & 1) as i32);
}
