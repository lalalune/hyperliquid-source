//! The replica line writer of node #115 at 0x595a6b0.
mod jem_shim;
mod sink;

use anyhow::{anyhow, Error};
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

/// Opaque work that may unwind, for the stand-ins in `base`.
#[no_mangle]
#[inline(never)]
pub fn opaque(p: *const u8) {
    if black_box(p as usize) == 1 {
        panic!()
    }
}

/// More messages, so that the formatting call stays shared.
#[inline(never)]
pub fn other_errors(a: &str, b: u64) -> [Error; 3] {
    [anyhow!("other {a}"), anyhow!("{b} others"), anyhow!("none")]
}

base::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);

fn main() {
    black_box(sink::HeightLiner::log as *const ());
    black_box(sink::renew as *const ());
    black_box(sink::once as *const ());
    black_box(base::liner::users as *const ());
    black_box(other_errors as *const ());
    black_box([f0, f1, f2, f3, f4, f5, f6, f7, f8, f9]);
}
