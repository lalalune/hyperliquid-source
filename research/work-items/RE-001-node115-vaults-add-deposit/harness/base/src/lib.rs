#![forbid(unsafe_code)]
//! Boundary crate. The target reaches the event report through GOT slot
//! 0x64e4ea8, so it lives outside the vault crate. The body is a stub.
use std::hint::black_box;
use std::panic::Location;

/// 20-byte account address.
pub type User = [u8; 20];

/// Keeps an unwinding edge in a stub.
#[inline(never)]
pub fn may_panic() {
    if black_box(false) {
        panic!()
    }
}

/// Reports a checked-arithmetic event and returns (stub).
#[inline(never)]
pub fn report(kind: u32, at: &'static Location<'static>) {
    may_panic();
    black_box((kind, at));
}

const EPSILON: f64 = 1e-15;

/// The finite ratio of two amounts, as in the matched withdrawal gate 0x44ab4a0.
pub fn checked_ratio(numerator: f64, denominator: f64) -> Option<f64> {
    if !numerator.is_finite() || !denominator.is_finite() {
        return None;
    }
    let ratio = if numerator < 0.0 && numerator > -EPSILON {
        if denominator < EPSILON {
            return None;
        }
        0.0 / denominator
    } else {
        if (numerator < 0.0) | (denominator < EPSILON) {
            return None;
        }
        numerator / denominator
    };
    ratio.is_finite().then_some(ratio)
}


/// a / b, or 0 when a is below 1e-7 or the checked ratio does not exist. In its own crate, as the target's location
/// l1/src/qtys/impl_ntl.rs suggests: the two tests of b are then joined after the loop invariants were moved.
pub fn ratio(a: f64, b: f64) -> f64 {
    if a < 1e-7 { 0.0 } else { checked_ratio(a, b).unwrap_or(0.0) }
}
