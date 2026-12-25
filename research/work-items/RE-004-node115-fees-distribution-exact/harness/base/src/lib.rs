// SPDX-License-Identifier: MIT
//! Types and helpers that the node keeps in crates below the fee code.
#![forbid(unsafe_code)]
use std::hash::{Hash, Hasher};

pub mod l1_map;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    /// 0x4717440 writes the 20 bytes without a length.
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

/// Nonfinite values become zero, everything else is limited to `[low, high]`.
pub fn finite_clamp(x: f64, low: f64, high: f64) -> f64 {
    if !x.is_finite() {
        0.0
    } else if x < low || x > high {
        x.clamp(low, high)
    } else {
        x
    }
}
