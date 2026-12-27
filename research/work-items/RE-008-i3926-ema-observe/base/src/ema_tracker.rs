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
        let elapsed = if let Some(delta) = self.last.map(|last| now.signed_duration_since(last)) {
            let seconds = {
                let seconds = delta.num_seconds();
                let nanos = delta.subsec_nanos();
                seconds as f64 + nanos as f64 / 1e9
            };
            let elapsed = seconds.max(0.);
            elapsed.is_finite().then_some(elapsed).unwrap_or_default()
        } else {
            1.0
        };
        let decay = {
            let q = elapsed / self.scale;
            let decay = (-(if q.is_finite() && q >= 0. { q } else { 0. })).exp();
            assert!(decay <= 1.);
            decay
        };
        self.last = Some(now);
        self.numer *= decay;
        self.denom *= decay;
        self.numer = sample.mul_add(elapsed, self.numer);
        self.denom += elapsed;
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
    #[inline(never)]
    #[no_mangle]
    pub fn observe(&mut self, sample: f64, now: &NaiveDateTime, cutoff: &NaiveDateTime) {
        if now <= cutoff {
            return;
        }
        let reference = self.reference;
        let end = support::saturating_add(&reference, TimeDelta::seconds(30));
        if *now <= end {
            return;
        }
        if self.last_accepted.is_some_and(|last| last > *now) {
            return;
        }
        self.tracker.update(sample, *now);
        self.last_accepted = Some(*now);
    }
}
