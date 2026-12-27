// SPDX-License-Identifier: MIT
//! Admission at 0x5a72580. The outer and inner clocks are distinct.

use base::{Sample, ema_tracker::EmaTracker};
use chrono::{NaiveDateTime, TimeDelta};

pub struct TimedEma {
    pub tracker: EmaTracker,
    pub last_accepted: Option<NaiveDateTime>,
    pub reference: NaiveDateTime,
}

impl TimedEma {
    #[inline(never)]
    pub fn observe(&mut self, sample: f64, now: NaiveDateTime, cutoff: NaiveDateTime) {
        if now <= cutoff {
            return;
        }
        let end = Sample(self.reference) + TimeDelta::seconds(30);
        if now <= end.0 {
            return;
        }
        if self.last_accepted.is_some_and(|last| last > now) {
            return;
        }
        self.tracker.update(sample, now);
        self.last_accepted = Some(now);
    }
}
