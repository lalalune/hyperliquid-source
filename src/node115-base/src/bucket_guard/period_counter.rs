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
        // A stepped-back clock must not move the anchor into an earlier
        // period: returning to the original period would then look like a
        // fresh period and reset the count a second time.
        if current >= previous {
            self.last = *now;
        }
        self.count <= limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    #[test]
    fn a_clock_step_back_does_not_reset_the_original_period_twice() {
        let period = NonZeroU64::new(60_000).unwrap();
        let start = NaiveDateTime::default() + TimeDelta::seconds(120);
        let mut counter = PeriodCounter { count: 0, last: start };
        assert!(counter.record(&start, period, 2));
        assert!(counter.record(&start, period, 2));
        // Clock steps back into the previous period, then returns.
        let stepped_back = start - TimeDelta::seconds(60);
        assert!(!counter.record(&stepped_back, period, 2));
        assert!(!counter.record(&start, period, 2));
        assert_eq!(counter.count, 4);
        // The next genuine period still restarts the count.
        let next = start + TimeDelta::seconds(60);
        assert!(counter.record(&next, period, 2));
        assert_eq!(counter.count, 1);
    }
}
