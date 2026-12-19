use std::collections::BTreeMap;

use node115_staking::rewards::distribute_validator_staged_reward;

#[test]
fn distribute_validator_staged_reward_does_not_overpay_when_stakes_overflow_u64() {
    let delegators = BTreeMap::from([([0x01; 20], u64::MAX), ([0x02; 20], u64::MAX)]);
    let outcome = distribute_validator_staged_reward(10_000, 0, &delegators);
    let total_paid: u64 = outcome.delegator_payouts.values().sum();
    assert!(
        total_paid <= outcome.delegator_pool_wei,
        "overpaid {total_paid} from pool {}",
        outcome.delegator_pool_wei
    );
    assert!(outcome.delegator_payouts.is_empty());

    // Normal non-overflowing delegator split remains unchanged.
    let normal = BTreeMap::from([([0x01; 20], 300), ([0x02; 20], 700)]);
    let normal_out = distribute_validator_staged_reward(10_000, 0, &normal);
    assert_eq!(normal_out.delegator_payouts.get(&[0x01; 20]), Some(&3_000));
    assert_eq!(normal_out.delegator_payouts.get(&[0x02; 20]), Some(&7_000));
}
