use node115_certificate_caller::Timestamp;

#[test]
fn full_signed_year_field_agrees_with_floor_division() {
    for year in -262_144_i64..=262_143 {
        let y = year - 1;
        let previous = 365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400);
        let date = (year as u32) << 13 | 1 << 4;
        let stamp = Timestamp::from_packed_calendar(u64::from(date), 0);
        assert_eq!(stamp.seconds, (previous + 1 - 719_163) * 86_400, "{year}");
    }
}

#[test]
fn calendar_edges_and_raw_subsecond_word() {
    for (year, ordinal, expected) in [
        (1, 1, -62_135_596_800),
        (1900, 60, -2_203_891_200),
        (1970, 1, 0),
        (2000, 60, 951_782_400),
        (2000, 366, 978_220_800),
    ] {
        for second in [0_u32, 86_399, u32::MAX] {
            for nanos in [0, 250, 251, 65_535, 65_536, 1_999_999_999, u32::MAX] {
                let raw = (u64::from(second) << 32) | (year << 13) | (ordinal << 4) | 0xf;
                let stamp = Timestamp::from_packed_calendar(raw, nanos);
                assert_eq!(stamp.seconds, expected + i64::from(second));
                assert_eq!(stamp.nanos, nanos);
            }
        }
    }
}
