#![forbid(unsafe_code)]
//! The jemalloc global allocator lives in the library crate.

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    hl_rsc_b_m2_lib::run_all(n);
}
