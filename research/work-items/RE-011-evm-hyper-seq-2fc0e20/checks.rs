
#[cfg(test)]
mod clock_checks {
    use super::*;
    #[test]
    fn first_year() {
        for (period, expected) in [(2_000, 15_768_000), (60_000, 525_600)] {
            let guard = BucketGuard::one_year_in(period).0;
            assert_eq!(guard.bucket_millis.get(), period);
            assert_eq!(guard.last_bucket, expected);
        }
    }
    #[test]
    #[allow(unsafe_code)]
    fn epoch_boundaries() {
        for (day, ms, expected) in [(0, 0, 0), (0, 1, 1), (-1, 999, 0)] {
            let date = chrono::NaiveDate::from_ymd_opt(1970, 1, 1).unwrap()
                .and_hms_milli_opt(0, 0, 0, ms).unwrap() + chrono::Duration::days(day);
            // Same compiler, ABI and chrono rlib as the linked base function.
            assert_eq!(unsafe { unix_millis(&date) }, expected);
        }
    }
}
