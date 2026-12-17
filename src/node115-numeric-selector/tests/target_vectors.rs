//! Target-grounded boundary and adversarial tests for node #115
//! `0x46aa760..0x46aab78` numeric selector byte policy (`RE-014-numeric-byte-policy-115`, `#3906`).

use node115_numeric_selector::{Selector, project};

#[test]
fn maps_purr_usdc_and_canonical_at_and_hash_selectors() {
    assert_eq!(project(b"PURR/USDC"), Selector::Numeric(0));
    assert_eq!(project(b"PURR/USDT"), Selector::CopySource(b"PURR/USDT"));

    // `@` requires 1..=99_999_999
    assert_eq!(project(b"@1"), Selector::Numeric(1));
    assert_eq!(project(b"@99999999"), Selector::Numeric(99_999_999));
    assert_eq!(project(b"@0"), Selector::CopySource(b"@0"));
    assert_eq!(project(b"@100000000"), Selector::CopySource(b"@100000000"));

    // `#` adds 100_000_000 with saturation (including `#0`)
    assert_eq!(project(b"#0"), Selector::Numeric(100_000_000));
    assert_eq!(project(b"#42"), Selector::Numeric(100_000_042));
    assert_eq!(
        project(b"#18446744073709551615"),
        Selector::Numeric(u64::MAX)
    );
}

#[test]
fn rejects_noncanonical_leading_zeros_signs_overflow_and_length_bounds() {
    for bad in [
        &b""[..],
        b"@",
        b"#",
        b"@01",
        b"#00",
        b"#01",
        b"@+1",
        b"#-1",
        b"@1a",
        b"#18446744073709551616", // u64 overflow
        b"#100000000000000000000", // len 22 > 21
        b"BTC",
    ] {
        assert_eq!(
            project(bad),
            Selector::CopySource(bad),
            "expected CopySource fallback for {:?}",
            core::str::from_utf8(bad)
        );
    }
}
