use base::ema::EmaTracker;
use chrono::{NaiveDateTime, TimeDelta};

pub struct TimedEma {
    tracker: EmaTracker,
    last_accepted: Option<NaiveDateTime>,
    reference: NaiveDateTime,
}

impl TimedEma {
    #[inline(never)]
    pub(crate) fn observe(&mut self, sample: f64, now: NaiveDateTime, cutoff: NaiveDateTime) {
        if now <= cutoff {
            return;
        }
        let end = self.reference.checked_add_signed(TimeDelta::seconds(30));
        if now <= end.unwrap_or(NaiveDateTime::MAX) {
            return;
        }
        if self.last_accepted.is_some_and(|last| now < last) {
            return;
        }
        self.tracker.update(sample, now);
        self.last_accepted = Some(now);
    }

    #[cfg(feature = "model")]
    pub fn new(scale: f64, reference: NaiveDateTime) -> Self {
        Self { tracker: EmaTracker::new(scale), last_accepted: None, reference }
    }
    #[cfg(feature = "model")]
    pub fn tracker(&self) -> &EmaTracker {
        &self.tracker
    }
}
