use node115_digest_reference_handoff::timer::{Clock, FALLBACK};

#[test]
fn packed_year_and_ordinal_limits() {
    let first = Clock((-262143 << 13) | 26, 0, 0);
    assert_eq!(first.shift_days(-1), None);
    assert_eq!(FALLBACK.shift_days(1), None);
    assert_eq!(FALLBACK.shift_days(i32::MIN), None);
    assert_eq!(first.shift_days(i32::MAX), None);
    let last = Clock(366 * 16 + 4, 123, 456);
    assert_eq!(last.shift_days(1), Some(Clock(8192 + 30, 123, 456)));
    for invalid in [0, 4, 21, 367 * 16 + 4, 8192 + 366 * 16 + 14] {
        assert_eq!(Clock(invalid, 0, 0).shift_days(0), None);
    }
}
