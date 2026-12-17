use chrono::{DateTime, NaiveDate};
use node115_base::bucket_guard::BucketGuard;
use node115_base::time::{absolute_seconds, from_unix_millis, unix_millis};

#[test]
fn milliseconds_drop_submillisecond_precision_and_clamp_before_epoch() {
    for (seconds, nanos, expected) in [
        (-1, 999_999_999, 0),
        (0, 999_999, 0),
        (0, 1_000_000, 1),
        (86_400, 123_456_789, 86_400_123),
        (4_294_967_296, 0, 4_294_967_296_000),
    ] {
        let t = DateTime::from_timestamp(seconds, nanos)
            .unwrap()
            .naive_utc();
        assert_eq!(unix_millis(&t), expected);
    }
}

#[test]
fn fractional_seconds_are_symmetric_across_zero_and_the_second_boundary() {
    let a = DateTime::from_timestamp(-1, 999_999_999)
        .unwrap()
        .naive_utc();
    for (nanos, expected) in [(0, 1e-9_f64), (750_000_000, 0.750_000_001)] {
        let b = DateTime::from_timestamp(0, nanos).unwrap().naive_utc();
        assert_eq!(absolute_seconds(&a, &b).to_bits(), expected.to_bits());
        assert_eq!(absolute_seconds(&b, &a).to_bits(), expected.to_bits());
    }
    assert_eq!(absolute_seconds(&a, &a).to_bits(), 0);
}

#[test]
fn duration_preserves_the_leap_second_at_the_end_of_a_minute() {
    let day = NaiveDate::from_ymd_opt(2015, 6, 30).unwrap();
    let leap = day.and_hms_nano_opt(12, 34, 59, 1_500_000_000).unwrap();
    let next = day.and_hms_opt(12, 35, 1).unwrap();
    assert_eq!(unix_millis(&next) - unix_millis(&leap), 500);
    assert_eq!(absolute_seconds(&leap, &next), 1.5);
    assert_eq!(absolute_seconds(&next, &leap), 1.5);
}

#[test]
fn unsigned_millis_reaches_the_last_calendar_day_and_reports_the_original_input() {
    // Last millisecond of 262142-12-31 in the captured packed-date constructor.
    const LAST: u64 = 8_210_266_876_799_999;
    let end = NaiveDate::from_ymd_opt(262_142, 12, 31)
        .unwrap()
        .and_hms_milli_opt(23, 59, 59, 999)
        .unwrap();
    assert_eq!(from_unix_millis(LAST).unwrap(), end);
    for ms in [0, 999, 1_000, 86_400_001, LAST] {
        assert_eq!(unix_millis(&from_unix_millis(ms).unwrap()), ms);
    }
    for ms in [LAST + 1, i64::MAX as u64 + 1, u64::MAX] {
        assert_eq!(
            from_unix_millis(ms).unwrap_err().to_string(),
            format!("from_unix_millis: out-of-range input {ms}")
        );
    }
}

#[test]
fn stored_bucket_uses_saturating_multiplication_before_calendar_conversion() {
    let mut guard = BucketGuard::new(1_250);
    assert_eq!(unix_millis(&guard.last_bucket_start_time()), 0);
    assert!(guard.guard(2_600));
    assert_eq!(unix_millis(&guard.last_bucket_start_time()), 2_500);

    guard.last_bucket = u64::MAX;
    let panic = std::panic::catch_unwind(|| guard.last_bucket_start_time()).unwrap_err();
    let message = panic.downcast_ref::<String>().unwrap();
    assert!(message.contains("from_unix_millis: out-of-range input 18446744073709551615"));
}

#[test]
fn calendar_parser_consumes_the_entire_input_and_preserves_parse_error_kinds() {
    use chrono::format::{ParseError, ParseErrorKind};
    use node115_base::time::{calendar_hour, parse_calendar_time};
    // The caller at 0x449205e supplies these eleven format bytes.
    let format = "%Y%m%d-%H%M";
    let leap_day = NaiveDate::from_ymd_opt(2024, 2, 29).unwrap();
    let last_minute = parse_calendar_time("20240229-2359", format).unwrap();
    assert_eq!(last_minute, leap_day.and_hms_opt(23, 59, 0).unwrap());
    assert_eq!(calendar_hour(&last_minute), 23);
    assert_eq!(
        calendar_hour(&parse_calendar_time("2024/02/29 00:00", "%Y/%m/%d %H:%M").unwrap()),
        0
    );
    for (input, kind) in [
        ("20240229-2359x", ParseErrorKind::TooLong),
        ("20240229-", ParseErrorKind::TooShort),
        ("20230229-0830", ParseErrorKind::OutOfRange),
    ] {
        let err = parse_calendar_time(input, format).unwrap_err();
        assert_eq!(err.downcast_ref::<ParseError>().unwrap().kind(), kind);
    }
}

#[test]
fn calendar_hour_matches_the_node_multiply_and_both_failure_edges() {
    use node115_base::time::{HourDecodeError, calendar_hour, hour_from_secs_of_day};

    // 0x1567ad8 rejects the input before the multiplication at 0x1567ae7.
    // Use the raw-word API for values outside Chrono's valid day.
    for seconds in 0..0xe1000_u32 {
        let hour = ((u64::from(seconds) * 0x91a2_b3c5) >> 43) as u8;
        let expected = if seconds < 0x15f90 {
            Ok(hour)
        } else {
            Err(HourDecodeError::ExceedsExtendedDayWindow)
        };
        assert_eq!(hour_from_secs_of_day(seconds), expected);
        if seconds < 86_400 {
            let time = DateTime::from_timestamp(i64::from(seconds), 999_999_999)
                .unwrap()
                .naive_utc();
            assert_eq!(calendar_hour(&time), hour);
            assert_eq!(node115_base::calendar_hour::calendar_hour(&time), hour);
        }
    }
    for seconds in [0xe1000, 0xe1001, u32::MAX] {
        assert_eq!(
            hour_from_secs_of_day(seconds),
            Err(HourDecodeError::ExceedsU8HourRange)
        );
    }
}
