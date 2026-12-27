// SPDX-License-Identifier: MIT
//! Time-weighted accumulators for one link.

use chrono::NaiveDateTime;

#[derive(Clone, Copy, Debug)]
pub struct EmaTracker {
    pub numer: f64,
    pub denom: f64,
    pub scale: f64,
    pub last: Option<NaiveDateTime>,
}

impl EmaTracker {
    pub fn new(scale: f64) -> Self {
        Self {
            numer: 0.,
            denom: 0.,
            scale,
            last: None,
        }
    }

    /// The first accepted sample has weight one. Later weights are seconds
    /// elapsed since the last update of this accumulator.
    #[inline]
    pub fn update(&mut self, sample: f64, now: NaiveDateTime) {
        let elapsed = self.last.map_or(1., |last| crate::seconds_since(now, last));

        let decay = {
            let q = elapsed / self.scale;

            // A nonfinite quotient preserves the old weight even when a large
            // finite quotient would have made the exponential underflow.
            let valid = q.is_finite() & (q >= 0.);
            let proposed = (-q).exp();
            let decay = if valid { proposed } else { 1. };

            // Check before committing either the clock or sums. The condition
            // includes an unordered input in the failure case.
            assert!(decay <= 1.);
            decay
        };

        self.last = Some(now);
        self.numer *= decay;
        self.denom *= decay;
        self.numer = sample.mul_add(elapsed, self.numer);
        self.denom += elapsed;
    }
}
