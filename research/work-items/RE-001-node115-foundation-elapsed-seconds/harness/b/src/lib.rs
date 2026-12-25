//! node 115 0x15642f0: seconds since an Instant, with a non-finite result read as zero.
use std::time::Instant;

#[cfg(not(feature = "eq"))]
pub fn elapsed_secs(start: Instant) -> f64 {
    let x = start.elapsed().as_secs_f64();
    if x.is_finite() { x } else { 0.0 }
}

/// Control: comparing with positive infinity only.
#[cfg(feature = "eq")]
pub fn elapsed_secs(start: Instant) -> f64 {
    let x = start.elapsed().as_secs_f64();
    if x == f64::INFINITY { 0.0 } else { x }
}
