use node115_numeric_selector::{project, Selector::*};
// RE-014-numeric-byte-policy-115, 0x46aa760.
#[test]
fn canonical_decimal_overflow_falls_back_before_saturating_offset() {
    for bytes in [
        b"@0".as_slice(),
        b"@100000000",
        b"#01",
        b"#18446744073709551616",
        b"PURR/USDT",
        b"@\xff",
    ] {
        assert_eq!(project(bytes), CopySource(bytes));
    }
    assert_eq!(project(b"PURR/USDC"), Numeric(0));
    assert_eq!(project(b"@99999999"), Numeric(99_999_999));
    assert_eq!(project(b"#0"), Numeric(100_000_000));
    assert_eq!(project(b"#18446744073709551615"), Numeric(u64::MAX));
}
