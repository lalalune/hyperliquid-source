// SPDX-License-Identifier: MIT
//! Scaling of integer quantities by a float.
use num::finite_clamp;

/// Product limited to the i64 range, zero when not finite, then a saturating cast.
fn scale(x: i64, k: f64) -> i64 {
    finite_clamp(x as f64 * k, i64::MIN as f64, i64::MAX as f64) as i64
}

fn check_unsigned(x: i64) {
    u64::try_from(x).unwrap();
}

pub fn scale_unsigned(x: i64, k: f64) -> u64 {
    check_unsigned(x);
    scale(x, k).max(0) as u64
}
