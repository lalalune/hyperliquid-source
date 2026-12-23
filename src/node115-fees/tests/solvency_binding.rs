use node115_fees::{
    BaseFeeRates, FeeSchedule, StakeDiscountTier,
    fee_schedule_compose::Outcome::{Passed, Rejected},
};

fn schedule() -> FeeSchedule {
    FeeSchedule {
        rates: BaseFeeRates {
            perp_cross: 0.000101,
            perp_add: 0.0,
            spot_cross: 0.000101,
            spot_add: 0.0,
        },
        vip_tiers: vec![],
        mm_tiers: vec![],
        referral_discount: 0.04,
        referrer_keep: 0.1,
        destination: [0; 20],
        extra_destination_fractions: vec![],
        stake_discount_tiers: vec![StakeDiscountTier {
            bps_of_max_supply_staked: 1.0,
            discount: 0.2,
        }],
        weigh_spot_volume_double: false,
    }
}

#[test]
fn caller_duplicates_keep_for_both_sides() {
    let mut s = schedule();
    assert_eq!(s.validate_with_solvency(1.0), Passed);
    s.referrer_keep = 1.0;
    assert_eq!(s.validate_with_solvency(0.0), Rejected);
}

#[test]
fn referral_before_stake_on_perp() {
    let mut s = schedule();
    s.rates.perp_add = -1.981120000000001e-05;
    assert_eq!(s.validate_with_solvency(0.0), Rejected);
    s.rates.perp_add = -1.98112e-05;
    assert_eq!(s.validate_with_solvency(0.0), Passed);
}

#[test]
fn referral_before_stake_on_spot() {
    let mut s = schedule();
    s.rates.spot_add = -1.981120000000001e-05;
    assert_eq!(s.validate_with_solvency(0.0), Rejected);
    s.rates.spot_add = -1.98112e-05;
    assert_eq!(s.validate_with_solvency(0.0), Passed);
}
