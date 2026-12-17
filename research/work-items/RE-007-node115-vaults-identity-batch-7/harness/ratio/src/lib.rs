#![forbid(unsafe_code)]
//! Checked ratio (`0x14ca350`), shared by vault and clearinghouse callers.
use std::hint::black_box;

const EPSILON: f64 = 1e-15;

/// `0x14ca350..0x14ca3e4`: `(1, numerator / denominator)`, or `(0, _)` when an
/// input or the quotient is not finite, the numerator is negative or the
/// denominator is below epsilon. A numerator in `(-epsilon, 0)` counts as zero.
///
/// The second word of a rejected input is the numerator after that clamp. The
/// known callers do not read it; the match depends on it (see README).
#[inline(never)]
pub fn checked_ratio(numerator: f64, denominator: f64) -> (u64, f64) {
    // This copy decides the direction of one branch in the compiled code.
    let unclamped = numerator;
    if !numerator.is_finite() || !denominator.is_finite() {
        return (0, numerator);
    }
    let ratio = if numerator < 0.0 && numerator > -EPSILON {
        let clamped = 0.0;
        if denominator < EPSILON {
            return (0, clamped);
        }
        clamped / denominator
    } else {
        if (unclamped < 0.0) | (denominator < EPSILON) {
            return (0, unclamped);
        }
        unclamped / denominator
    };
    (ratio.is_finite() as u64, ratio)
}

/// Control: the same checks as an `Option`, so a rejection carries no value.
/// It compiles to other bytes and must not match.
#[inline(never)]
pub fn control_option(numerator: f64, denominator: f64) -> Option<f64> {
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

pub fn anchor() {
    black_box(checked_ratio as fn(f64, f64) -> (u64, f64));
    black_box(control_option as fn(f64, f64) -> Option<f64>);
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: [f64; 14] = [
        0.0, -0.0, 1.0, -1.0, 1e-15, -1e-15, 9.9e-16, -9.9e-16, 5e-324, -5e-324,
        f64::MAX, f64::NAN, f64::INFINITY, f64::NEG_INFINITY,
    ];

    /// Boundaries read from the target: strict clamp window, denominator
    /// equality admitted, quotient overflow rejected.
    #[test]
    fn boundaries() {
        assert_eq!(checked_ratio(-9.9e-16, 1.0), (1, 0.0));
        assert_eq!(checked_ratio(-1e-15, 1.0).0, 0);
        assert_eq!(checked_ratio(1.0, 1e-15), (1, 1.0 / 1e-15));
        assert_eq!(checked_ratio(1.0, 9.9e-16).0, 0);
        assert_eq!(checked_ratio(f64::MAX, 1e-15).0, 0);
        assert_eq!(checked_ratio(3.0, 2.0), (1, 1.5));
    }

    #[test]
    fn agrees_with_option_form() {
        for n in F {
            for d in F {
                let (ok, q) = checked_ratio(n, d);
                let option = (ok == 1).then_some(q);
                assert_eq!(option.map(f64::to_bits), control_option(n, d).map(f64::to_bits));
            }
        }
    }
}
