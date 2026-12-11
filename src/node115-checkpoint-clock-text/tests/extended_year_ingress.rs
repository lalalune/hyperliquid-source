use node115_checkpoint_clock_text::{
    parse_checkpoint_clock, render_checkpoint_clock, stage_decoded_clock_pair,
};
use node115_time_producer::{MAX_YEAR, MIN_YEAR, from_ce_day};

#[test]
fn stages_signed_years_and_year_zero_with_their_native_flags() {
    for (text, year, ordinal) in [
        ("7-1-2T3:4:5", 7, 2),
        (" -0400 - 2 - 29 T 3 : 4 : 5.123456789987 ", -400, 60),
        ("-262143-01-01T00:00:00", MIN_YEAR, 1),
        ("-0400-02-29T12:34:56.125", -400, 60),
        ("-0001-12-31T23:59:60.123456789", -1, 365),
        ("0000-02-29T00:00:00", 0, 60),
        ("+010000-02-29T00:00:00", 10000, 60),
        ("+262142-12-31T23:59:59.999999999", MAX_YEAR, 365),
    ] {
        let clock = parse_checkpoint_clock(text).unwrap();
        assert_eq!((clock.date.year, clock.date.ordinal), (year, ordinal));
        let canonical = render_checkpoint_clock(
            clock.date.packed as u32,
            clock.seconds_of_day,
            clock.nanoseconds,
        )
        .unwrap();
        assert_eq!(parse_checkpoint_clock(canonical.as_str()), Some(clock));
        let mut image = [0u8; 0x27a8];
        stage_decoded_clock_pair(&mut image, 0, text, "0001-01-01T00:00:00").unwrap();
        assert_eq!(&image[0x60..0x64], &clock.date.packed.to_le_bytes());
        assert_eq!(
            &image[0x6c..0x70],
            &from_ce_day(1).unwrap().packed.to_le_bytes()
        );
    }
}

#[test]
fn checks_range_leap_days_and_required_sign_before_staging() {
    for invalid in [
        "-262144-12-31",
        "+262143-01-01",
        "10000-01-01",
        "-0100-02-29",
        "+2147483647-01-01",
        "-999999999999999999999999999-01-01",
        "--0001-01-01",
    ] {
        let mut image = [0x5au8; 0x27a8];
        let original = image;
        let height = u64::from_le_bytes([0x5a; 8]);
        assert!(
            stage_decoded_clock_pair(
                &mut image,
                height,
                "2000-01-01T00:00:00",
                &format!("{invalid}T00:00:00")
            )
            .is_err()
        );
        assert_eq!(image, original);
    }
}
