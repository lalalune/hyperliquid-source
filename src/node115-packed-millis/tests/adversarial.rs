use node115_packed_millis::{convert, Milliseconds};

fn pack_date(year: i32, ordinal: u32, low4: u32) -> u32 {
    ((year << 13) as u32) | ((ordinal & 0x1ff) << 4) | (low4 & 0xf)
}

#[test]
fn unix_epoch_clamping_and_low_nibble_invariance() {
    for low4 in 0..16u32 {
        assert_eq!(
            convert(pack_date(1970, 1, low4), 0, 0),
            Milliseconds { raw: 0, clamped: 0 }
        );
    }

    assert_eq!(
        convert(pack_date(1969, 365, 0), 86_399, 999_999_999),
        Milliseconds { raw: -1, clamped: 0 }
    );
    assert_eq!(
        convert(pack_date(1970, 1, 0), 0, 1_000_000),
        Milliseconds { raw: 1, clamped: 1 }
    );
}

#[test]
fn gregorian_leap_year_cycles_positive_and_negative() {
    let day_ms = 86_400_000i64;
    let year_len_days = |y: i32| -> i64 {
        let start = convert(pack_date(y, 1, 0), 0, 0).raw;
        let next = convert(pack_date(y + 1, 1, 0), 0, 0).raw;
        assert_eq!((next - start) % day_ms, 0);
        (next - start) / day_ms
    };

    assert_eq!(year_len_days(2000), 366);
    assert_eq!(year_len_days(1900), 365);
    assert_eq!(year_len_days(2024), 366);
    assert_eq!(year_len_days(2025), 365);
    assert_eq!(year_len_days(0), 366);
    assert_eq!(year_len_days(-1), 365);
    assert_eq!(year_len_days(-4), 366);
    assert_eq!(year_len_days(-100), 365);
    assert_eq!(year_len_days(-400), 366);
}

#[test]
fn extreme_raw_u32_domain_and_nanos_truncation() {
    assert_eq!(convert(pack_date(1970, 1, 0), 0, 999_999).raw, 0);
    assert_eq!(convert(pack_date(1970, 1, 0), 0, 1_000_000).raw, 1);
    assert_eq!(convert(pack_date(1970, 1, 0), 0, u32::MAX).raw, 4_294);

    let min_year = convert(0x8000_0000, 0, 0);
    assert!(min_year.raw < 0);
    assert_eq!(min_year.clamped, 0);

    let max_year = convert(0x7fff_ffff, u32::MAX, u32::MAX);
    assert!(max_year.raw > 0);
    assert_eq!(max_year.clamped, max_year.raw as u64);

    let base = convert(pack_date(2026, 100, 0), 10, 0).raw;
    assert_eq!(convert(pack_date(2026, 101, 0), 10, 0).raw - base, 86_400_000);
    assert_eq!(convert(pack_date(2026, 100, 0), 11, 0).raw - base, 1_000);
}

#[test]
fn restart_overflow_then_same_bucket_then_fallback() {
    use node115_packed_millis::restart::RestartState;
    let mut state = RestartState {
        amount: Some(u64::MAX),
        period: 1.try_into().unwrap(),
        last_bucket: 0,
        multiplier: 2,
        value: 117,
        asset_index: 0,
        fallback: 88,
        pending: [1, 0x32, 0x54, 0x76, 0x98],
        previous: [0xaa; 5],
    };
    let epoch = pack_date(1970, 1, 0);
    let mut out = [0xcc; 32];
    // Differential replay row 24, including the original amount at scale 255.
    let old = state.pending;
    state.restart([epoch, 0, 1_000_000], 42, &[255], &mut out);
    assert_eq!(state.value, 117);
    assert_eq!(state.amount, None);
    assert_eq!(state.previous, old);
    assert_eq!(&out[8..13], &old);
    assert_eq!(&out[24..], &0x0efe07b27dd78b14_u64.to_le_bytes());
    let after = state.clone();
    state.restart([epoch, 0, 1_999_999], 43, &[], &mut out);
    assert_eq!(state, after);
    assert_eq!(&out[16..24], &2_u64.to_le_bytes());
    state.restart([epoch, 0, 2_000_000], 44, &[], &mut out);
    assert_eq!(state.value, 88);
    assert_eq!(state.previous, [0, 0x32, 0x54, 0x76, 0x98]);
    assert_eq!(&out[16..24], &[0; 8]);
}
