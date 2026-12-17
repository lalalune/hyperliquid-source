//! Target-grounded boundary and adversarial tests for node #115
//! `node115_date_from_ce_days` packed-date converter (`#3906`).

use node115_daycount_date::node115_date_from_ce_days;

fn decode_packed(packed: u32) -> (i32, u32, u32) {
    let year = (packed as i32) >> 13;
    let ordinal = (packed >> 4) & 0x1ff;
    let flags = packed & 0xf;
    (year, ordinal, flags)
}

#[test]
fn converts_ce_day_anchors_and_leap_boundaries() {
    // Day 1 -> 0001-01-01 (common year, flag bit 3 set)
    let d1 = node115_date_from_ce_days(1);
    assert_ne!(d1, 0);
    assert_eq!(decode_packed(d1).0, 1);
    assert_eq!(decode_packed(d1).1, 1);
    assert_ne!(decode_packed(d1).2 & 8, 0);

    // 1970-01-01 is CE day 719_163
    let epoch = node115_date_from_ce_days(719_163);
    assert_eq!(decode_packed(epoch).0, 1970);
    assert_eq!(decode_packed(epoch).1, 1);

    // 2000-12-31 (400-year leap year: ordinal 366, common bit 8 cleared)
    let y2k_end = node115_date_from_ce_days(730_485);
    assert_eq!(decode_packed(y2k_end).0, 2000);
    assert_eq!(decode_packed(y2k_end).1, 366);
    assert_eq!(decode_packed(y2k_end).2 & 8, 0);

    // Negative CE day: day 0 -> year 0, Dec 31 (year 0 is leap: ordinal 366)
    let y0_end = node115_date_from_ce_days(0);
    assert_eq!(decode_packed(y0_end).0, 0);
    assert_eq!(decode_packed(y0_end).1, 366);
    assert_eq!(decode_packed(y0_end).2 & 8, 0);
}

#[test]
fn rejects_out_of_range_and_i32_max_overflow_with_zero() {
    assert_eq!(node115_date_from_ce_days(i32::MAX), 0);
    assert_eq!(node115_date_from_ce_days(i32::MAX - 364), 0);
    assert_eq!(node115_date_from_ce_days(i32::MIN), 0);

    // Beyond +262142 / -262143 year limits
    assert_eq!(node115_date_from_ce_days(100_000_000), 0);
    assert_eq!(node115_date_from_ce_days(-100_000_000), 0);
}
