// SPDX-License-Identifier: MIT
//! Signed notional arithmetic (`l1/src/qtys/mod.rs` and `l1/src/qtys/impl_ntl.rs`).
#![forbid(unsafe_code)]

use ext::{finite_clamp, overflow_event};
use std::ops::Sub;
use std::panic::Location;

/// Signed notional in `10^-8` USDC units.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct SignedNtl(pub i64);

impl SignedNtl {
    /// Unsigned-to-signed conversion (`l1/src/qtys/mod.rs:847:1`).
    #[inline]
    pub fn from_unsigned(value: u64) -> Self {
        Self(i64::try_from(value).unwrap())
    }

    /// Scale an unsigned entry notional by a floating-point fraction and clamp to `i64`.
    #[inline]
    pub fn scale(x: u64, k: f64) -> Self {
        Self(finite_clamp(x as f64 * k, i64::MIN as f64, i64::MAX as f64) as i64)
    }

    /// Convert to display USDC units (`1e-8`), returning exact `0.0` for zero.
    #[inline]
    pub fn to_f(self) -> f64 {
        if self.0 == 0 {
            0.0
        } else {
            self.0 as f64 / 1e8
        }
    }
}

impl Sub for SignedNtl {
    type Output = Self;

    /// Checked subtraction alerting `overflow_event` (`l1/src/qtys/impl_ntl.rs:16:1`) then saturating.
    fn sub(self, rhs: Self) -> Self {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Self(v),
            None => {
                overflow_event(0, Location::caller());
                Self(self.0.saturating_sub(rhs.0))
            }
        }
    }
}

/// Ratio `sz_wei / total_wei` as `f64`, returning `None` when `total_wei == 0` or `sz_wei` is `None`.
pub fn wei_fraction(sz_wei: Option<u64>, total_wei: u64) -> Option<f64> {
    if total_wei == 0 {
        return None;
    }
    let sz_wei = sz_wei?;
    Some((sz_wei as f64) / (total_wei as f64))
}
