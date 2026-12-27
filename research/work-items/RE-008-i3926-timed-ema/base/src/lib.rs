// SPDX-License-Identifier: MIT
//! Timestamp operations used by the latency sampler.

use chrono::{NaiveDateTime, TimeDelta};

pub mod ema_tracker;

#[derive(Clone, Copy)]
pub struct Sample(pub NaiveDateTime);

impl std::ops::Add<TimeDelta> for Sample {
    type Output = Self;

    fn add(self, span: TimeDelta) -> Self {
        Self(self.0.checked_add_signed(span).unwrap_or(NaiveDateTime::MAX))
    }
}

pub fn seconds_since(to: NaiveDateTime, from: NaiveDateTime) -> f64 {
    let delta = to.signed_duration_since(from);
    let secs = delta.num_seconds();
    let frac = delta.subsec_nanos();
    let seconds = secs as f64 + f64::from(frac) / 1e9;
    let seconds = seconds.max(0.);
    if seconds.is_finite() { seconds } else { 0. }
}
