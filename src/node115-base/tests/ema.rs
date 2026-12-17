use chrono::{DateTime, NaiveDateTime, TimeDelta};
use node115_base::guards::{EmaTracker, TimedEma};

fn epoch() -> NaiveDateTime {
    DateTime::UNIX_EPOCH.naive_utc()
}

#[test]
fn both_cutoffs_are_exclusive_and_thirty_seconds_can_cross_midnight() {
    let start = epoch() - TimeDelta::seconds(15);
    let deadline = start + TimeDelta::seconds(30);
    let next = deadline + TimeDelta::nanoseconds(1);
    let mut record = TimedEma::new(4., start);
    let original = record;
    for (stamp, cutoff) in [(deadline, start), (next, next), (deadline, next)] {
        record.observe(9., stamp, cutoff);
        assert_eq!(record, original);
    }
    record.observe(9., next, deadline);
    assert_eq!(record.tracker().value(), 9.);
    assert_eq!(record.tracker().denom(), 1.);
    let mut overflow = TimedEma::new(1., NaiveDateTime::MAX - TimeDelta::seconds(29));
    overflow.observe(5., NaiveDateTime::MAX, start);
    assert_eq!(overflow.tracker().try_value(), None);
}

#[test]
fn old_time_rejected_but_equal_time_runs_the_arithmetic() {
    let start = epoch();
    let now = start + TimeDelta::seconds(100);
    let mut record = TimedEma::new(4., start);
    record.observe(8., now, start);
    let original = record;
    record.observe(f64::NAN, now - TimeDelta::nanoseconds(1), start);
    assert_eq!(record, original);
    record.observe(99., now, start);
    assert_eq!(record, original);
    record.observe(f64::INFINITY, now, start);
    assert!(record.tracker().value().is_nan());
    assert_eq!(record.tracker().denom(), 1.);
}

#[test]
fn elapsed_weight_and_decay_use_the_same_fractional_span() {
    let mut ema = EmaTracker::new(2.);
    ema.update(7., epoch());
    ema.update(12., epoch() + TimeDelta::milliseconds(500));
    // exp(-0.25), independently rounded to binary64.
    let factor = 0.7788007830714049_f64;
    assert!((ema.denom() - (factor + 0.5)).abs() < 1e-15);
    assert!((ema.value() - (7. * factor + 6.) / (factor + 0.5)).abs() < 1e-14);
}

#[test]
fn negative_or_nonfinite_quotients_preserve_prior_weight() {
    for scale in [
        -1.,
        0.,
        -0.,
        f64::from_bits(1),
        f64::INFINITY,
        f64::NAN,
        f64::MAX,
    ] {
        let mut ema = EmaTracker::new(scale);
        ema.update(1., epoch());
        ema.update(4., epoch() + TimeDelta::seconds(2));
        assert_eq!(ema.denom(), 3.);
        assert_eq!(ema.value(), 3.);
    }
    let mut ema = EmaTracker::new(0.001);
    ema.update(1., epoch());
    ema.update(4., epoch() + TimeDelta::seconds(2));
    assert_eq!(ema.denom(), 2.);
    assert_eq!(ema.value(), 4.);
}

#[test]
fn fused_numerator_retains_the_roundoff_after_cancellation() {
    let mut ema = EmaTracker::new(0.);
    ema.update(-1., epoch());
    ema.update(10., epoch() + TimeDelta::milliseconds(100));
    // The nearest f64 to 0.1 multiplied by ten exceeds one by exactly 2^-54.
    assert_eq!(ema.value(), (f64::EPSILON / 4.) / 1.1);
    let before = ema.value();
    ema.update(3., epoch());
    assert_eq!(ema.value(), before);
}
