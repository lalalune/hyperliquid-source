use core::num::NonZeroU64;
use node115_base::bucket_guard::window::{BucketWindow, YEAR_MILLIS};

fn at(ms: i64) -> chrono::NaiveDateTime {
    chrono::DateTime::from_timestamp_millis(ms).unwrap().naive_utc()
}

#[test]
fn initial_bucket_is_floored_at_one_year() {
    let w: BucketWindow<u64> = BucketWindow::new(NonZeroU64::new(3).unwrap(), &at(0));
    assert_eq!(w.guard.bucket_millis, 3_000);
    assert_eq!(w.guard.last_bucket, YEAR_MILLIS / 3_000);
    assert!(w.entries.is_empty());
    assert_eq!(w.pending, 0);
    let w: BucketWindow<u64> = BucketWindow::new(NonZeroU64::new(3).unwrap(), &at(-5));
    assert_eq!(w.guard.last_bucket, YEAR_MILLIS / 3_000);
}

#[test]
fn later_time_and_interval_cap() {
    let now = 1_765_000_000_123;
    let w: BucketWindow<u64> = BucketWindow::new(NonZeroU64::new(3).unwrap(), &at(now));
    assert_eq!(w.guard.last_bucket, now as u64 / 3_000);
    let w: BucketWindow<u64> = BucketWindow::new(NonZeroU64::new(u64::MAX).unwrap(), &at(now));
    assert_eq!(w.guard.bucket_millis, 172_800_000);
    assert_eq!(w.guard.last_bucket, now as u64 / 172_800_000);
}
