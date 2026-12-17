// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use ntl_share_qtys::{clamp_finite, ntl_i64_from_f64};

#[test]
fn clamp_finite_handles_non_finite_and_bounds() {
    assert_eq!(clamp_finite(f64::NAN, -10.0, 10.0), 0.0);
    assert_eq!(clamp_finite(f64::INFINITY, -10.0, 10.0), 0.0);
    assert_eq!(clamp_finite(f64::NEG_INFINITY, -10.0, 10.0), 0.0);
    assert_eq!(clamp_finite(-25.0, -10.0, 10.0), -10.0);
    assert_eq!(clamp_finite(25.0, -10.0, 10.0), 10.0);
    assert_eq!(clamp_finite(3.5, -10.0, 10.0), 3.5);
}

#[test]
fn ntl_i64_from_f64_handles_extremes_and_non_finite() {
    assert_eq!(ntl_i64_from_f64(f64::NAN), 0);
    assert_eq!(ntl_i64_from_f64(f64::INFINITY), 0);
    assert_eq!(ntl_i64_from_f64(f64::NEG_INFINITY), 0);
    assert_eq!(ntl_i64_from_f64(0.0), 0);
    assert_eq!(ntl_i64_from_f64(-42.9), -42);
    assert_eq!(ntl_i64_from_f64(1e30), i64::MAX);
    assert_eq!(ntl_i64_from_f64(-1e30), i64::MIN);
}
