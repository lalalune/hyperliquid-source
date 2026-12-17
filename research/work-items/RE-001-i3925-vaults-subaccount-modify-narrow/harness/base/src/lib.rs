#![forbid(unsafe_code)]
//! Boundary crate for the shared first-party helper at `0x15ed960`. The target
//! calls it through the GOT, so it must live outside the matched crate.
use std::{hint::black_box, time::Duration};

/// Stub: only the call signature is modelled; the body is not compared.
#[inline(never)]
pub fn duration_from_secs(secs: f64) -> Duration {
    if black_box(false) {
        panic!();
    }
    black_box(secs);
    black_box(Duration::ZERO)
}

/// Stub for the saturating-arithmetic reporter behind GOT slot `0x64e4ea8`.
#[inline(never)]
pub fn report_overflow(kind: u32, location: &'static std::panic::Location<'static>) {
    if black_box(false) {
        panic!();
    }
    black_box((kind, location));
}

/// Length gate: Ok(value) when its length is at most max, else Err(err()).
pub fn check_len<T: AsRef<[u8]>, E, F: FnOnce() -> E>(value: T, max: usize, err: F) -> Result<T, E> {
    if value.as_ref().len() > max {
        return Err(err());
    }
    Ok(value)
}
