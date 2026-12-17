#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;

fn main() {
    let host = black_box("exämple.test.com");
    let args = black_box(vec!["hl-node".to_string(), "--chain".to_string(), "Mainnet".to_string()]);
    let ts = black_box("2026-01-02T03:04:05Z");
    let num = black_box("12345678901234567890");
    let a = hl_i3929_conc_lib::exercise_idna_and_icu(host);
    let b = hl_i3929_conc_lib::exercise_clap(&args);
    let c = hl_i3929_conc_lib::exercise_chrono(ts, 1_700_000_000, 123);
    let d = hl_i3929_conc_lib::exercise_primitive_types(num, 7);
    let e = hl_i3929_conc_lib::exercise_smallvec_and_want(80);
    black_box((a, b, c, d, e));
}
