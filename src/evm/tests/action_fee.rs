use evm::gas::{quote_action_fee, ActionFeeError::*, ActionFeeParent};

fn parent(gas_used: u64, gas_limit: u64, base_fee_wei: u64) -> Option<ActionFeeParent> {
    Some(ActionFeeParent {
        gas_used,
        gas_limit,
        base_fee_wei,
    })
}

#[test]
fn queue_guard_precedes_price_and_conversion() {
    // 0x2bff5e6 precedes the checked increase at 0x143e7f6.
    let overflow = parent(10, 10, u64::MAX);
    assert_eq!(quote_action_fee(10, overflow, None, 0), Err(QueueFull));
    assert_eq!(quote_action_fee(9, overflow, None, 0), Err(PriceOverflow));
    assert_eq!(quote_action_fee(9, None, None, 0), Ok(2_000));
}

#[test]
fn absent_limit_and_explicit_zero_are_distinct() {
    // Floor price converts 100 gas to one Core wei. Round before adding.
    assert_eq!(quote_action_fee(0, None, Some(0), 7), Ok(7));
    assert_eq!(quote_action_fee(0, None, Some(100), 7), Ok(8));
    assert_eq!(quote_action_fee(0, None, Some(101), 7), Ok(9));
}

#[test]
fn adjust_parent_before_clamping_and_rounding() {
    // 0x42131e6 passes elasticity 2 and denominator 8. Limit 11 targets 5.
    let quote = |used, limit, fee| quote_action_fee(0, parent(used, limit, fee), None, 0);
    assert_eq!(quote(10, 11, 200_000_000), Ok(4_500));
    assert_eq!(quote(5, 11, 200_000_000), Ok(4_000));
    assert_eq!(quote(0, 11, 200_000_000), Ok(3_500));
    assert_eq!(quote(0, 11, 110_000_000), Ok(2_000));
    assert_eq!(quote(1, 1, 200_000_000), Ok(4_000));
    // One extra gas above target gives a minimum +1 wei price increment.
    assert_eq!(quote(15_000_001, 30_000_000, 100_000_000), Ok(2_001));
}

#[test]
fn total_cap_is_inclusive_and_addition_cannot_wrap() {
    // 0x2bffd86 compares the combined charge, including the no-addend arm.
    let cap = 10_000_000_000;
    assert_eq!(quote_action_fee(0, None, Some(cap * 100), 0), Ok(cap));
    assert_eq!(
        quote_action_fee(0, None, Some(cap * 100 + 1), 0),
        Err(FeeLimit)
    );
    assert_eq!(quote_action_fee(0, None, None, cap - 2_000), Ok(cap));
    assert_eq!(quote_action_fee(0, None, None, cap - 1_999), Err(FeeLimit));
    assert_eq!(quote_action_fee(0, None, None, u64::MAX), Err(FeeLimit));
    let max = parent(5, 10, u64::MAX);
    assert_eq!(quote_action_fee(0, max, Some(u64::MAX), 0), Err(FeeLimit));
}
