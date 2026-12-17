//! RE-007 #3916, node #115. The isolated caller checks the sign of the
//! quotient at 0x3beb91b, after unsigned division at 0x448b884.
use clearinghouse::margin_user_state::{
    available_margin_isolated, MarginRequirement, MarginStateError, MarginTableStore,
    PositionMarginInput,
};

fn available(
    size: i64,
    balance: i64,
    leverage: u32,
    requirement: MarginRequirement,
) -> Result<(i64, bool), MarginStateError> {
    let position = PositionMarginInput {
        is_isolated: true,
        leverage,
        raw_usd: balance,
        szi: size,
        margin_table_id: 1,
    };
    available_margin_isolated(
        0,
        Some(&position),
        &[1],
        requirement,
        1,
        &MarginTableStore::new(),
    )
}

#[test]
fn signed_limit_applies_to_required_margin_after_leverage_and_cap() {
    use MarginRequirement::{Initial, InitialCapped};

    // A unit mark makes the short's magnitude exactly 2^63 at MIN.
    // The model represents the target's unwrap failure as an error.
    assert_eq!(
        available(-i64::MAX, i64::MAX, 1, Initial),
        Ok((-i64::MAX, false))
    );
    let rejected = Err(MarginStateError::NegativeMarginUsed(i64::MIN));
    assert_eq!(available(i64::MIN, i64::MAX, 1, Initial), rejected);
    assert_eq!(available(i64::MIN, i64::MAX, 2, InitialCapped), rejected);
    assert_eq!(
        available(i64::MIN, i64::MAX, 2, Initial),
        Ok((-1 - (1_i64 << 62), false))
    );
}

#[test]
fn exact_minimum_and_subtraction_underflow_have_distinct_reports() {
    // At 2x the requirement is 2^62. Both account additions are exact.
    // Only the second subtraction takes the overflow path at 0x3beb7f4.
    let half = 1_i64 << 62;
    for (balance, reported) in [(half, false), (half - 1, true)] {
        assert_eq!(
            available(i64::MIN, balance, 2, MarginRequirement::Initial),
            Ok((i64::MIN, reported))
        );
    }
}
