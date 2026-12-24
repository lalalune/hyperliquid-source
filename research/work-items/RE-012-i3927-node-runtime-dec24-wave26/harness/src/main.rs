//! Start-up of the replica line writer of node #115, at 0x5a6dd30.
mod jem_shim;
mod replica;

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

/// More users of the date formatter.
#[inline(never)]
pub fn stamps() -> [String; 2] {
    let now = chrono::Utc::now().naive_utc();
    [now.format("%Y").to_string(), now.format("%d").to_string()]
}

base::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);

fn main() {
    black_box(replica::replica_line as *const ());
    black_box(replica::save_other as *const ());
    black_box(stamps as *const ());
    black_box(base::dirs::other_thread as *const ());
    black_box(other_errors as *const ());
    black_box([f0, f1, f2, f3, f4, f5, f6, f7, f8, f9]);
}
