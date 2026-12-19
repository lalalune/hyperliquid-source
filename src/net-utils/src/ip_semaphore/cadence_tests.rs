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
fn a_clock_step_backwards_is_due_and_reanchors() {
    let mut cadence = Cadence::new(5.);
    let first = NaiveDateTime::default() + TimeDelta::seconds(3_600);
    assert!(cadence.tick(Sample(first)));
    // Wall time steps back an hour: without re-anchoring, no tick is due
    // until it passes `first + 5s` again.
    let stepped_back = NaiveDateTime::default();
    assert!(cadence.tick(Sample(stepped_back)));
    assert_eq!(cadence.last, Some(Sample(stepped_back)));
    assert!(!cadence.tick(Sample(stepped_back + TimeDelta::seconds(5))));
    assert!(cadence.tick(
        Sample(stepped_back + TimeDelta::seconds(5) + TimeDelta::nanoseconds(1))
    ));
}
