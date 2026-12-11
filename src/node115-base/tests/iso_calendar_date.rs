use node115_base::iso_calendar_date::{DateError, parse_date};

#[test]
fn retrieves_the_packed_civil_day_from_the_visitors_format() {
    let leap_day = parse_date("2000-02-29").unwrap();
    assert_eq!(
        leap_day,
        node115_daycount_date::node115_date_from_ce_days(730179)
    );
    assert_eq!((leap_day as i32) >> 13, 2000);
    assert_eq!((leap_day >> 4) & 511, 60);
    assert_eq!(parse_date(" 2000 \u{2009}- 2 -29\r\n"), Ok(leap_day));
    assert_eq!((parse_date("+262142-12-31").unwrap() as i32) >> 13, 262142);
    assert_eq!((parse_date("-0001-1-1").unwrap() as i32) >> 13, -1);
}

#[test]
fn preserves_error_precedence_and_does_not_accept_loose_suffixes() {
    assert_eq!(parse_date("2024-02"), Err(DateError::TooShort));
    assert_eq!(parse_date("2024/02/29"), Err(DateError::Invalid));
    assert_eq!(parse_date("1900-02-29!"), Err(DateError::TooLong));
    assert_eq!(parse_date("1900-02-29"), Err(DateError::OutOfRange));
    assert_eq!(parse_date("2024-13-1!"), Err(DateError::OutOfRange));
    assert_eq!(parse_date("262142-1-1"), Err(DateError::Invalid));
}
