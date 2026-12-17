use node115_daycount_date::node115_date_from_ce_days as packed;
// RE-014-daycount-date-115, 0x1628f50. CE day one is a Monday.
#[test]
fn cycle_rollover_and_checked_range() {
    assert_eq!(packed(0), (366 << 4) | 4);
    assert_eq!(packed(1), (1 << 13) | 0x1e);
    assert_eq!(packed(719163), (1970 << 13) | 0x1a);
    assert_eq!(packed(737791), (2021 << 13) | 0x1b);
    for raw in [i32::MIN, i32::MAX - 365, i32::MAX] {
        assert_eq!(packed(raw), 0);
    }
}
