use node115_symbol_prefix::{observe, PrefixObservation};

#[test]
fn direct_usdc_and_purr_are_case_and_length_exact() {
    assert_eq!(observe(b"USDC"), PrefixObservation::Direct(0));
    assert_eq!(observe(b"PURR"), PrefixObservation::Direct(1));
    for bad in [&b""[..], b"usdc", b"USDC ", b"PURR\0", b"PUR", b"USD"] {
        assert_eq!(observe(bad), PrefixObservation::Rejected);
    }
}

#[test]
fn outcome_token_decimal_boundaries_and_overflow_rejection() {
    match observe(b"outcomeToken0") {
        PrefixObservation::NeedsAllocation(req) => {
            assert_eq!(req.parsed, 0);
            assert_eq!(req.decimal_bytes(), b"0");
        }
        other => panic!("expected NeedsAllocation, got {other:?}"),
    }
    match observe(b"outcomeToken18446744073709551615") {
        PrefixObservation::NeedsAllocation(req) => {
            assert_eq!(req.parsed, u64::MAX);
            assert_eq!(req.decimal_bytes(), b"18446744073709551615");
        }
        other => panic!("expected NeedsAllocation, got {other:?}"),
    }
    // u64::MAX + 1 overflows -> Rejected
    assert_eq!(
        observe(b"outcomeToken18446744073709551616"),
        PrefixObservation::Rejected
    );
    assert_eq!(
        observe(b"outcomeToken99999999999999999999999"),
        PrefixObservation::Rejected
    );
}

#[test]
fn leading_plus_and_zeros_normalize_decimal_bytes() {
    match observe(b"outcomeToken+0") {
        PrefixObservation::NeedsAllocation(req) => {
            assert_eq!(req.parsed, 0);
            assert_eq!(req.decimal_bytes(), b"0");
        }
        other => panic!("expected NeedsAllocation, got {other:?}"),
    }
    match observe(b"outcomeToken+00042") {
        PrefixObservation::NeedsAllocation(req) => {
            assert_eq!(req.parsed, 42);
            assert_eq!(req.decimal_bytes(), b"42");
        }
        other => panic!("expected NeedsAllocation, got {other:?}"),
    }
}

#[test]
fn malformed_suffixes_signs_and_non_ascii_rejected() {
    for bad in [
        &b"outcomeToken"[..],
        b"outcomeToken+",
        b"outcomeToken++1",
        b"outcomeToken-1",
        b"outcomeToken 1",
        b"outcomeToken1 ",
        b"outcomeToken1a",
        b"outcomeToken\xff",
        b"OutcomeToken1",
    ] {
        assert_eq!(observe(bad), PrefixObservation::Rejected, "input={bad:?}");
    }
}
