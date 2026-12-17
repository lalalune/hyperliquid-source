//! The per-key check at node #115 0x5a30130, over the averages in [`super::EmaTracker`].
use super::EmaTracker;
use crate::runtime_utils::TrackedFile;
use chrono::NaiveDateTime;

/// Limits that the node reads from a reloadable file.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LatencyLimits {
    /// Largest accepted average. An equal average passes.
    pub max: f64,
    /// False when the flag byte at +8 is nonzero, which turns off the average check.
    pub enforce: bool,
}

/// Why a key fails the check, in the node's tag order.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LatencyFault {
    /// The map has no row for the key.
    Absent,
    /// The row's time is more than 180 seconds old. Carries the age in seconds.
    Stale(f64),
    /// The average is above the limit. Carries the average.
    High(f64),
}

/// Check one row, given its average and time. The average is tested before the age.
///
/// Negative and non-finite averages count as zero, and a time in the future has age zero.
pub fn latency_fault(
    row: Option<(&EmaTracker, NaiveDateTime)>,
    limits: &LatencyLimits,
    now: NaiveDateTime,
) -> Option<LatencyFault> {
    check_latency(row, || limits, now)
}

impl TrackedFile<LatencyLimits> {
    /// At #115 0x5a303a4 and 0x5a3043b each read reports a failed load.
    /// Missing rows skip both reads. Only an above-limit average reads the mode.
    pub fn latency_fault(
        &self,
        row: Option<(&EmaTracker, NaiveDateTime)>,
        now: NaiveDateTime,
        mut report: impl FnMut(std::fmt::Arguments<'_>),
    ) -> Option<LatencyFault> {
        check_latency(row, || self.value(&mut report), now)
    }
}

fn check_latency<'a>(
    row: Option<(&EmaTracker, NaiveDateTime)>,
    mut limits: impl FnMut() -> &'a LatencyLimits,
    now: NaiveDateTime,
) -> Option<LatencyFault> {
    let Some((tracker, time)) = row else {
        return Some(LatencyFault::Absent);
    };
    let value = tracker.value();
    let average = if value.is_finite() && value >= 0. {
        value
    } else {
        0.
    };
    if average > limits().max && limits().enforce {
        return Some(LatencyFault::High(average));
    }
    let delta = now.signed_duration_since(time);
    let age = (delta.num_seconds() as f64 + f64::from(delta.subsec_nanos()) / 1e9).max(0.);
    (age > 180.).then_some(LatencyFault::Stale(age))
}
