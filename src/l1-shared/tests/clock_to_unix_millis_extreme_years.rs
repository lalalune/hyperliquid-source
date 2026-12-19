use l1_shared::nonce_set::clock_to_unix_millis;

#[test]
fn clock_to_unix_millis_handles_extreme_years_without_overflow_or_wrap() {
    assert_eq!(clock_to_unix_millis(1970, 1, 0, 0), 0);
    assert_eq!(clock_to_unix_millis(1970, 1, 1, 500_000_000), 1_500);
    assert_eq!(clock_to_unix_millis(1969, 365, 86_399, 999_999_999), 0);

    // |year| >= 292_278_994 previously overflowed i64 (panicked in debug, wrapped in release).
    assert_eq!(
        clock_to_unix_millis(300_000_000, 1, 0, 0),
        9_467_023_432_780_800_000
    );
    assert_eq!(clock_to_unix_millis(-300_000_000, 1, 0, 0), 0);
    assert_eq!(clock_to_unix_millis(i32::MAX, 1, 0, 0), u64::MAX);
    assert_eq!(clock_to_unix_millis(i32::MIN, 1, 0, 0), 0);
}
