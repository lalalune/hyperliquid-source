use chrono::{DateTime, NaiveDateTime, TimeDelta};
use node115_base::bucket_guard::observer::{ObserverStats, Totals};
use node115_base::bucket_guard::observer::deadline;

fn time(seconds: i64) -> NaiveDateTime {
    DateTime::from_timestamp(seconds, 0).unwrap().naive_utc()
}

#[test]
fn zero_bypasses_clock_and_the_boundary_sample_stays_in_the_window() {
    let mut state = ObserverStats::new(time(0), time(0).date(), false);
    assert_eq!(state.record(0, f64::NAN, || panic!("clock")), None);
    assert_eq!(state.day_totals(), Totals::default());
    assert_eq!(state.record(4, 1., || time(30)), None);
    let after = time(30) + TimeDelta::nanoseconds(1);
    let report = state.record(1, 6., || after).unwrap();
    assert_eq!(report.time, after);
    assert_eq!(report.day, None);
    let w = report.window;
    assert_eq!((w.count, w.calls), (5, 2));
    assert_eq!((w.mean, w.p50, w.p95, w.maximum), (2., 6., 6., 6.));
    assert_eq!(w.rate, Some(10. / 30.000000001));
    assert_eq!(state.record(1, 3., || time(60)), None);
    let w = state.record(1, 5., || time(61)).unwrap().window;
    assert_eq!((w.mean, w.calls, w.count), (4., 2, 2));
}

#[test]
fn date_changes_clear_the_day_only_and_the_sample_deviation_uses_n_minus_one() {
    let mut state = ObserverStats::new(time(-20), time(-20).date(), false);
    state.record(10, 23., || time(-2));
    for i in 1..10 {
        state.record(1, i as f64, || time(0));
    }
    let report = state.record(2, 10., || time(11)).unwrap();
    assert_eq!((report.window.count, report.window.calls), (21, 11));
    assert_eq!(report.window.maximum, 23.);
    let d = report.day.unwrap();
    assert_eq!((d.samples, d.total_count), (10, 11));
    assert_eq!(d.total_mean, 65. / 11.);
    assert_eq!(d.rate, Some((d.total_mean * 11.) / 11.));
    assert_eq!((d.p50, d.p90, d.p95, d.maximum), (6., 10., 10., 10.));
    assert_eq!(d.mean, 5.5);
    assert_eq!(d.std_dev, (82.5_f64 / 9.).sqrt());
    assert!(!d.scaled);
    assert!(state.record(1, 7., || time(-1)).is_none());
    assert_eq!(
        state.day_totals(),
        Totals {
            count: 1,
            calls: 1,
            sum: 7.
        }
    );
}

#[test]
fn first_two_thousand_in_window_latest_two_thousand_in_day() {
    let mut state = ObserverStats::new(time(0), time(0).date(), true);
    for i in 0..2000 {
        assert!(state.record(1, i as f64, || time(0)).is_none());
    }
    let report = state.record(1, 2000., || time(40)).unwrap();
    let w = report.window;
    assert_eq!((w.count, w.calls), (100050, 2001));
    assert_eq!(
        (w.p50, w.p95, w.maximum, w.mean),
        (1000., 1900., 2000., 1000.)
    );
    let d = report.day.unwrap();
    assert!(d.scaled);
    assert_eq!((d.samples, d.total_count), (2000, 100050));
    assert_eq!(
        (d.p50, d.p90, d.p95, d.mean, d.total_mean),
        (1001., 1801., 1901., 1000.5, 1000.)
    );
    // Daily samples survive the window reset.
    let next = state.record(1, 2001., || time(71)).unwrap().day.unwrap();
    assert_eq!((next.p50, next.samples), (1002., 2000));
}

#[test]
fn invalid_products_are_zero_but_raw_values_keep_their_total_order() {
    let mut state = ObserverStats::new(time(0), time(0).date(), false);
    let nan = f64::from_bits(0x7ff8_0000_0000_0042);
    for v in [-1., -0., 0., -2., -3., -4., f64::INFINITY, 1., 2.] {
        state.record(1, v, || time(0));
    }
    let report = state.record(1, nan, || time(31)).unwrap();
    assert_eq!(report.day, None);
    assert_eq!(report.window.mean, 0.3);
    assert_eq!(report.window.p50.to_bits(), 0);
    assert_eq!(report.window.p95.to_bits(), nan.to_bits());
    assert_eq!(report.window.maximum.to_bits(), nan.to_bits());
    let w = state.record(2, -0., || time(62)).unwrap().window;
    assert_eq!(w.maximum.to_bits(), (-0_f64).to_bits());
}

#[test]
fn product_and_accumulated_sum_overflow_have_different_fallbacks() {
    let mut state = ObserverStats::new(time(0), time(0).date(), false);
    state.record(2, f64::MAX, || time(0));
    assert_eq!(state.day_totals().sum, 0.);
    state.record(1, f64::from_bits(1), || time(1));
    assert_eq!(state.day_totals().sum.to_bits(), 1);
    state.record(1, f64::MAX, || time(1));
    assert_eq!(state.day_totals().sum, f64::MAX);
    let w = state.record(1, f64::MAX, || time(31)).unwrap().window;
    assert_eq!(state.day_totals().sum, 2_f64.powi(64));
    assert_eq!(w.mean, 2_f64.powi(64) / 5.);
    let mut scaled = ObserverStats::new(time(0), time(0).date(), true);
    scaled.record(u64::MAX / 50 + 1, 1., || time(0));
    let w = scaled.record(1, 0., || time(31)).unwrap().window;
    assert_eq!((w.count, w.calls, w.mean), (u64::MAX, 2, 1.));
}

#[test]
fn calendar_overflow_uses_max_and_the_interval_saturates_before_addition() {
    assert_eq!(deadline(&time(0), 600.), time(600));
    assert_eq!(
        deadline(&time(0), 1e12),
        time(0) + TimeDelta::nanoseconds(i64::MAX)
    );
    let last = NaiveDateTime::MAX;
    let start = last - TimeDelta::seconds(29);
    assert_eq!(deadline(&start, 30.), last);
    let mut state = ObserverStats::new(start, start.date(), false);
    assert_eq!(state.record(1, 2., || last), None);
}
