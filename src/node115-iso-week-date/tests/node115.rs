use node115_iso_week_date::{from_iso_week, Date, Weekday::*};
// 0x1628dd0. 2020-W53-5 and CE day 737791 describe the same Friday.
#[test]
fn final_week_uses_flags_of_the_adjusted_year() {
    assert_eq!(
        from_iso_week(2020, 53, Friday),
        Ok(Some(Date {
            year: 2021,
            ordinal: 1,
            flags: 11,
            packed: (2021 << 13) | 0x1b
        }))
    );
    assert_eq!(from_iso_week(2021, 53, Friday), Ok(None));
    assert_eq!(from_iso_week(i32::MAX, 0, Monday), Ok(None));
}
