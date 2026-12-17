use chrono::{DateTime, NaiveDateTime, TimeDelta};
use node115_base::guards::{EmaTracker, LatencyFault, LatencyLimits, latency_fault};

fn epoch() -> NaiveDateTime {
    DateTime::UNIX_EPOCH.naive_utc()
}

fn tracker(average: f64) -> EmaTracker {
    let mut tracker = EmaTracker::new(1.);
    tracker.update(average, epoch());
    tracker
}

const LIMITS: LatencyLimits = LatencyLimits {
    max: 0.5,
    enforce: true,
};

#[test]
fn a_missing_row_is_reported_even_without_enforcement() {
    for enforce in [true, false] {
        let limits = LatencyLimits { enforce, ..LIMITS };
        let fault = latency_fault(None, &limits, epoch());
        assert_eq!(fault, Some(LatencyFault::Absent));
    }
}

#[test]
fn both_limits_are_exclusive() {
    let check =
        |average, age| latency_fault(Some((&tracker(average), epoch())), &LIMITS, epoch() + age);
    let limit = TimeDelta::seconds(180);
    assert_eq!(check(0.5, limit), None);
    let late = limit + TimeDelta::milliseconds(500);
    assert_eq!(check(0.5, late), Some(LatencyFault::Stale(180.5)));
    let next = 0.5_f64.next_up();
    assert_eq!(check(next, limit), Some(LatencyFault::High(next)));
}

#[test]
fn a_high_average_hides_a_stale_row_only_while_enforced() {
    let (tracker, now) = (tracker(2.), epoch() + TimeDelta::seconds(200));
    let check = |enforce| {
        let limits = LatencyLimits { enforce, ..LIMITS };
        latency_fault(Some((&tracker, epoch())), &limits, now)
    };
    assert_eq!(check(true), Some(LatencyFault::High(2.)));
    assert_eq!(check(false), Some(LatencyFault::Stale(200.)));
}

#[test]
fn unusable_averages_and_future_times_count_as_zero() {
    let past = epoch() - TimeDelta::seconds(1000);
    for average in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.] {
        assert_eq!(
            latency_fault(Some((&tracker(average), epoch())), &LIMITS, past),
            None
        );
    }
    let empty = EmaTracker::new(1.);
    assert_eq!(
        latency_fault(Some((&empty, epoch())), &LIMITS, epoch()),
        None
    );
    let below_zero = LatencyLimits { max: -1., ..LIMITS };
    let fault = latency_fault(Some((&empty, epoch())), &below_zero, epoch());
    assert_eq!(fault, Some(LatencyFault::High(0.)));
}
