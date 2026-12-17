use core::num::NonZeroU64;
use node115_base::bucket_guard::period_counter::PeriodCounter;

fn at(ms: i64) -> chrono::NaiveDateTime {
    chrono::DateTime::from_timestamp_millis(ms).unwrap().naive_utc()
}

#[test]
fn same_period_counts_up_and_later_period_restarts() {
    let p = NonZeroU64::new(60_000).unwrap();
    let mut c = PeriodCounter { count: 0, last: at(120_000) };
    assert!(c.record(&at(120_001), p, 2));
    assert!(c.record(&at(179_999), p, 2));
    assert!(!c.record(&at(150_000), p, 2));
    assert_eq!(c.count, 3);
    assert_eq!(c.last, at(150_000));
    assert!(c.record(&at(180_000), p, 2));
    assert_eq!(c.count, 1);
}

#[test]
fn earlier_period_does_not_restart_and_count_saturates() {
    let p = NonZeroU64::new(1_000).unwrap();
    let mut c = PeriodCounter { count: u64::MAX, last: at(10_000) };
    assert!(c.record(&at(5_000), p, u64::MAX));
    assert_eq!(c.count, u64::MAX);
    let mut c = PeriodCounter { count: 7, last: at(0) };
    assert!(c.record(&at(-3_000), p, 1) == false);
    assert_eq!(c.count, 8);
}
