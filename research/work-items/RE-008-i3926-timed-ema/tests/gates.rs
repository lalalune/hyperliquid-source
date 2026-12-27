// SPDX-License-Identifier: MIT
use base::ema_tracker::EmaTracker;
use chrono::{DateTime, NaiveDateTime, TimeDelta};
use cons::ema::TimedEma;

fn epoch() -> NaiveDateTime {
    DateTime::UNIX_EPOCH.naive_utc()
}

fn seeded(scale: f64) -> TimedEma {
    let mut tracker = EmaTracker::new(scale);
    tracker.numer = 3.;
    tracker.denom = 2.;
    TimedEma {
        tracker,
        last_accepted: None,
        reference: epoch() - TimeDelta::seconds(60),
    }
}

#[test]
fn either_cutoff_can_veto_the_first_sample() {
    let next = epoch() + TimeDelta::nanoseconds(1);
    let mut ema = seeded(1.);
    ema.reference = epoch() - TimeDelta::seconds(30);
    ema.observe(7., epoch(), ema.reference);
    ema.observe(7., next, next);
    assert_eq!((ema.tracker.last, ema.last_accepted), (None, None));
    assert_eq!((ema.tracker.numer, ema.tracker.denom), (3., 2.));
    ema.observe(7., next, epoch());
    assert_eq!((ema.tracker.last, ema.last_accepted), (Some(next), Some(next)));
    assert_eq!(ema.tracker.denom, 2. * (-1_f64).exp() + 1.);
}

#[test]
fn calendar_overflow_saturates_the_reference_deadline() {
    let mut ema = seeded(1.);
    ema.reference = NaiveDateTime::MAX - TimeDelta::seconds(29);
    ema.observe(1., NaiveDateTime::MAX, epoch());
    assert_eq!(ema.tracker.last, None);
    assert_eq!(ema.last_accepted, None);
}

#[test]
fn equality_at_the_outer_clock_uses_the_inner_clock_for_weight() {
    let mut ema = seeded(2.);
    let prior = epoch() - TimeDelta::milliseconds(500);
    ema.tracker.last = Some(prior);
    ema.last_accepted = Some(epoch());
    ema.observe(f64::NAN, epoch() - TimeDelta::nanoseconds(1), ema.reference);
    assert_eq!(ema.tracker.numer, 3.);
    assert_eq!(ema.tracker.last, Some(prior));
    ema.observe(10., epoch(), ema.reference);
    let factor = (-0.25_f64).exp();
    assert_eq!(ema.tracker.numer, 3. * factor + 5.);
    assert_eq!(ema.tracker.denom, 2. * factor + 0.5);
    assert_eq!(ema.tracker.last, Some(epoch()));
}

#[test]
fn nonfinite_quotient_keeps_sums_but_finite_underflow_discards_them() {
    for scale in [0., -0., f64::from_bits(1), -1., f64::INFINITY, f64::NAN] {
        let mut ema = seeded(scale);
        ema.observe(4., epoch(), ema.reference);
        assert_eq!((ema.tracker.numer, ema.tracker.denom), (7., 3.));
    }
    let mut ema = seeded(1. / 1024.);
    ema.observe(4., epoch(), ema.reference);
    assert_eq!((ema.tracker.numer, ema.tracker.denom), (4., 1.));
}

#[test]
fn cancellation_exposes_the_single_rounding_of_mul_add() {
    let mut ema = seeded(f64::INFINITY);
    ema.tracker.last = Some(epoch());
    ema.tracker.numer = -1.;
    let sample = 1. / 10.;
    let now = epoch() + TimeDelta::seconds(10);
    ema.observe(sample, now, ema.reference);
    assert_eq!(sample * 10. - 1., 0.);
    assert_eq!(ema.tracker.numer, 2_f64.powi(-54));
}
