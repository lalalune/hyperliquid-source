#![forbid(unsafe_code)]

use serde::de::Error as DeError;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[inline(never)]
fn exercise_rmp_error_custom(n: u64) {
    type E = rmp_serde::decode::Error;
    let _ = core::hint::black_box(E::custom(format_args!("err1 {}", n)));
    let _ = core::hint::black_box(E::custom(format_args!("err2 {} {}", n, n + 1)));
    let _ = core::hint::black_box(E::invalid_length(n as usize, &"len"));
}

fn main() {
    let n: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    exercise_rmp_error_custom(n);
}
