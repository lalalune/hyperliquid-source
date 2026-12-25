use super::{Cadence, NaiveDateTime, Sample};
use chrono::{NaiveDate, TimeDelta};
use std::time::Duration;

#[test]
fn unrepresentable_delay_uses_the_shared_conversion_before_capping() {
    // with_tracking converts its Duration to f64. Rounding at u64::MAX
    // yields exactly 2^64, outside Duration::try_from_secs_f64's range.
    let seconds = Duration::MAX.as_secs_f64();
    assert_eq!(seconds, 2.0f64.powi(64));
    assert!(Duration::try_from_secs_f64(seconds).is_err());
    let mut cadence = Cadence::new(seconds);
    let first = NaiveDateTime::default();
    assert!(cadence.tick(Sample(first)));
    let at_cap = first + TimeDelta::nanoseconds(i64::MAX);
    assert!(!cadence.tick(Sample(at_cap)));
    assert_eq!(cadence.last, Some(Sample(first)));
    assert!(cadence.tick(Sample(at_cap + TimeDelta::nanoseconds(1))));
}

#[test]
fn calendar_overflow_compares_against_the_literal_maximum() {
    // Chrono can represent a leap second with a fractional word above
    // 999_999_999. The fallback at 0x4679d0 is an ordinary final second.
    let mut cadence = Cadence::new(60.);
    let start = NaiveDateTime::MAX - TimeDelta::seconds(1);
    assert!(cadence.tick(Sample(start)));
    assert!(!cadence.tick(Sample(NaiveDateTime::MAX)));
    let leap = NaiveDate::MAX
        .and_hms_nano_opt(23, 59, 59, 1_000_000_000)
        .unwrap();
    assert!(cadence.tick(Sample(leap)));
    assert_eq!(cadence.last, Some(Sample(leap)));
}

#[test]
fn nanosecond_rounding_preserves_the_strict_boundary_across_midnight() {
    let first = NaiveDateTime::default() - TimeDelta::nanoseconds(1);
    for (seconds, nanos) in [(1. / 1024., 976_562), (3. / 1024., 2_929_688)] {
        let mut cadence = Cadence::new(seconds);
        let equal = first + TimeDelta::nanoseconds(nanos);
        assert!(cadence.tick(Sample(first)));
        assert!(!cadence.tick(Sample(equal)));
        assert_eq!(cadence.last, Some(Sample(first)));
        assert!(cadence.tick(Sample(equal + TimeDelta::nanoseconds(1))));
    }
}

#[test]
fn a_clock_step_backwards_is_not_due_and_keeps_the_baseline() {
    // 0x154ce40 compares only `previous + interval` against the current
    // sample (0x154cf74, 0x154cfa7, 0x154cfb2); it never compares the
    // current sample with the previous one. An earlier sample is not due
    // and the store at 0x154cfbe is skipped, so the baseline stays.
    let mut cadence = Cadence::new(5.);
    let first = NaiveDateTime::default() + TimeDelta::seconds(3_600);
    assert!(cadence.tick(Sample(first)));
    let stepped_back = NaiveDateTime::default();
    assert!(!cadence.tick(Sample(stepped_back)));
    assert!(!cadence.tick(Sample(stepped_back + TimeDelta::seconds(5) + TimeDelta::nanoseconds(1))));
    assert!(!cadence.tick(Sample(first + TimeDelta::seconds(5))));
    assert_eq!(cadence.last, Some(Sample(first)));
    assert!(cadence.tick(Sample(first + TimeDelta::seconds(5) + TimeDelta::nanoseconds(1))));
}
