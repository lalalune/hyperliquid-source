use vaults::sub_account::naive_datetime_to_unix_ms_clamped;

#[test]
fn naive_datetime_to_unix_ms_clamped_handles_extreme_inputs_without_overflow() {
    // Valid baseline dates stay exact.
    assert_eq!(naive_datetime_to_unix_ms_clamped(1970, 1, 0, 0), 0);
    assert_eq!(
        naive_datetime_to_unix_ms_clamped(1970, 1, 1, 500_000_000),
        1_500
    );
    assert_eq!(naive_datetime_to_unix_ms_clamped(1969, 365, 86_399, 999_999_999), 0);

    // Year >= 1_469_874 previously overflowed `(y * 1461)` in i32.
    assert_eq!(
        naive_datetime_to_unix_ms_clamped(1_500_000, 1, 0, 0),
        47_273_260_780_800_000
    );

    // Large negative years previously overflowed `-cycles * 146_097` or `year - 1` / `1 - year` in i32.
    assert_eq!(naive_datetime_to_unix_ms_clamped(-5_883_516, 1, 0, 0), 0);
    assert_eq!(naive_datetime_to_unix_ms_clamped(i32::MIN, 1, 0, 0), 0);

    // Ordinal > i32::MAX previously wrapped negative via `ordinal as i32`.
    assert_eq!(
        naive_datetime_to_unix_ms_clamped(1970, u32::MAX, 0, 0),
        u64::from(u32::MAX - 1) * 86_400_000
    );

    // Extreme future year previously overflowed `total_secs * 1_000` in i64; must clamp to u64::MAX.
    assert_eq!(naive_datetime_to_unix_ms_clamped(i32::MAX, 1, 0, 0), u64::MAX);
}
