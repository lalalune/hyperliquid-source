//! The update at node #115 0x5a72580 and the quotient at 0x5a328cf.
use chrono::{NaiveDateTime, TimeDelta};

/// The two accumulators, time scale in seconds and internal sample clock.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EmaTracker {
    numer: f64,
    denom: f64,
    scale: f64,
    last: Option<NaiveDateTime>,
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

    /// Update the inner tracker after timestamp admission. The first sample
    /// has unit weight. Later weights use nonnegative elapsed seconds.
    #[inline]
    pub fn update(&mut self, sample: f64, now: NaiveDateTime) {
        let elapsed = if let Some(last) = self.last {
            let delta = now.signed_duration_since(last);
            let seconds =
                delta.num_seconds() as f64 + f64::from(delta.subsec_nanos()) / 1_000_000_000.0;
            let elapsed = seconds.max(0.);
            if elapsed.is_finite() { elapsed } else { 0. }
        } else {
            1.0
        };
        let q = elapsed / self.scale;
        // The checks at 0x5a7277d classify the quotient before exp.
        // In particular an infinite quotient retains the previous weight.
        let proposed = (-q).exp();
        let decay = if q.is_finite() && q >= 0. {
            proposed
        } else {
            1.
        };
        assert!(decay <= 1.);
        self.last = Some(now);
        self.numer *= decay;
        self.denom *= decay;
        self.numer = sample.mul_add(elapsed, self.numer);
        self.denom += elapsed;
    }

    /// Preserve the two lanes consumed by the latency row projection.
    pub(crate) fn accumulators(&self) -> (f64, f64) {
        (self.numer, self.denom)
    }

    pub fn try_value(&self) -> Option<f64> {
        (self.denom > 0.).then(|| self.numer / self.denom)
    }

    /// Quotient before the latency projection sanitizes its output.
    pub fn value(&self) -> f64 {
        if self.denom == 0. {
            return 0.;
        }
        assert!(self.denom > 0.);
        self.numer / self.denom
    }

    pub fn denom(&self) -> f64 {
        self.denom
    }
}

/// Timestamp gates surrounding the tracker in the record at 0x57d517d.
/// The last admitted timestamp at +40 is separate from the clock at +24.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TimedEma {
    tracker: EmaTracker,
    last_accepted: Option<NaiveDateTime>,
    reference: NaiveDateTime,
}

impl TimedEma {
    pub fn new(scale: f64, reference: NaiveDateTime) -> Self {
        Self {
            tracker: EmaTracker::new(scale),
            last_accepted: None,
            reference,
        }
    }

    pub fn tracker(&self) -> &EmaTracker {
        &self.tracker
    }

    /// Both cutoffs are strict. Repeating the last accepted time is valid.
    pub fn observe(&mut self, sample: f64, now: NaiveDateTime, cutoff: NaiveDateTime) {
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
}
