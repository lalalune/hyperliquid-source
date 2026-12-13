//! #115 map consumers at 0x2c2ce8b, 0x5569b47 and 0x38b75a9.
#[path = "timed_entries/rows.rs"]
mod rows;

use chrono::{DateTime, NaiveDateTime, TimeDelta};
use node115_base::l1_map::L1Map;
use rows::{CountedTime, RelativeDifference};
use std::mem::{offset_of, size_of};

#[test]
fn vacant_and_occupied_timestamp_rows_survive_both_representation_changes() {
    assert_eq!(size_of::<CountedTime>(), 24);
    assert_eq!(offset_of!(CountedTime, count), 0);
    assert_eq!(offset_of!(CountedTime, time), 8);
    let mut map = L1Map::new();
    let now = DateTime::UNIX_EPOCH.naive_utc();
    let key = [42u8; 20];
    for i in 0..=64 {
        let row: &mut CountedTime = map.entry([i; 20]).or_default();
        assert_eq!(row.count, 0);
        assert_eq!(row.time, None);
        if i == 42 {
            row.time = Some(now);
            row.count = 10;
        }
    }
    assert!(map.is_large());
    // The occupied branch returns the original count and timestamp. The
    // caller compares the count with 9 before it may change the timestamp.
    let row = map.entry(key).or_default();
    assert_eq!((row.count, row.time), (10, Some(now)));
    // The clear branch looks up an existing key without inserting a row.
    assert!(map.get_mut(&[99; 20]).is_none());
    map.get_mut(&key).unwrap().time = None;
    for i in 0..34 {
        map.remove(&[i; 20]);
    }
    assert!(!map.is_large());
    let row = map.entry(key).or_default();
    assert_eq!((row.count, row.time), (10, None));
    assert_eq!(map.len(), 31);
}

// The arithmetic after the successful price checks, with diagnostics omitted.
// The >period branch clears the row and skips the triggering observation.
fn observe(row: &mut RelativeDifference, now: NaiveDateTime, sample: f64) {
    let elapsed = row.time.map_or(1., |last| {
        let dt = now - last;
        (dt.num_seconds() as f64 + f64::from(dt.subsec_nanos()) / 1e9).max(0.)
    });
    if elapsed > row.period {
        *row = RelativeDifference {
            period: row.period.max(10.),
            ..Default::default()
        };
        return;
    }
    let decay = 1. - 1. / row.period;
    row.time = Some(now);
    row.numerator = sample.mul_add(elapsed, row.numerator * decay);
    row.denominator = row.denominator * decay + elapsed;
    row.count = row.count.saturating_add(1);
}

#[test]
fn relative_difference_defaults_reset_only_above_the_period() {
    assert_eq!(size_of::<RelativeDifference>(), 48);
    assert_eq!(offset_of!(RelativeDifference, period), 16);
    assert_eq!(offset_of!(RelativeDifference, count), 24);
    assert_eq!(offset_of!(RelativeDifference, time), 32);
    let mut map = L1Map::<u64, RelativeDifference>::new();
    for i in 0..=65 {
        map.entry(i).or_default();
    }
    let t = DateTime::UNIX_EPOCH.naive_utc();
    let row = map.entry(65).or_default();
    assert_eq!(
        (
            row.numerator,
            row.denominator,
            row.period,
            row.count,
            row.time
        ),
        (0., 0., 120., 0, None)
    );
    observe(row, t, 0.5);
    assert_eq!((row.numerator, row.denominator, row.count), (0.5, 1., 1));
    let end = t + TimeDelta::seconds(120);
    observe(row, end, 0.);
    let row = map.entry(65).or_default();
    assert_eq!(row.time, Some(end));
    assert_eq!(row.count, 2);
    assert_eq!(row.denominator, 120. + 119. / 120.);
    observe(
        row,
        end + TimeDelta::seconds(120) + TimeDelta::nanoseconds(1),
        1.,
    );
    assert_eq!(row, &RelativeDifference::default());
}

#[test]
fn relative_difference_earlier_time_keeps_decay_and_saturates_count() {
    let t = DateTime::UNIX_EPOCH.naive_utc();
    let mut row = RelativeDifference {
        count: u64::MAX,
        time: Some(t),
        period: 2.,
        numerator: 0.25,
        denominator: 1.,
    };
    let earlier = t - TimeDelta::milliseconds(1);
    observe(&mut row, earlier, 1.);
    assert_eq!(
        (row.numerator, row.denominator, row.count, row.time),
        (0.125, 0.5, u64::MAX, Some(earlier))
    );
    observe(&mut row, t + TimeDelta::seconds(2), 1.);
    assert_eq!(
        row,
        RelativeDifference {
            period: 10.,
            ..Default::default()
        }
    );
}
