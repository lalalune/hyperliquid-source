#![forbid(unsafe_code)]

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    std::process::exit((hl_rsc_g_std_lib::run_all(n) & 1) as i32);
}
