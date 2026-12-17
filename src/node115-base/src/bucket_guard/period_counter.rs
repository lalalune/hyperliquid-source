//! Per-period occurrence counter (node 115 0x420bdc0..0x420bfab, 491 B).
//! The count restarts at one when the call falls in a later period than the
//! previous call; otherwise it saturates upward. The call time is kept.

use crate::time::{unix_millis, NaiveDateTime};
use core::num::NonZeroU64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeriodCounter {
    pub count: u64,
    pub last: NaiveDateTime,
}

impl PeriodCounter {
    /// Records one call at now and reports whether the count in the current
    /// period is still at or below limit.
    pub fn record(&mut self, now: &NaiveDateTime, period_millis: NonZeroU64, limit: u64) -> bool {
        let previous = unix_millis(&self.last) / period_millis;
        let current = unix_millis(now) / period_millis;
        self.count = if previous < current { 1 } else { self.count.saturating_add(1) };
        self.last = *now;
        self.count <= limit
    }
}
