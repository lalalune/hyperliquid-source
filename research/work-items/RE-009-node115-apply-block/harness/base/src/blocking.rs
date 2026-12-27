//! Boundary of the blocking dispatch: one call per operation, with its mode.
use std::hint::black_box;

/// The body stands in for the real dispatch; it is only too large to be inlined.
pub fn run_maybe_blocking<T, W: FnOnce() -> T>(work: W, mode: u32) -> T {
    repeated!(black_box(mode).checked_add(black_box(1)).unwrap());
    work()
}
