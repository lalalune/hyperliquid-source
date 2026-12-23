use node115_fees::{
    BaseFeeRates, FeeSchedule,
    fee_schedule_compose::{
        FloorSide::{First, Second},
        Outcome::{Passed, Rejected},
    },
};

fn sample() -> FeeSchedule {
    FeeSchedule {
        rates: BaseFeeRates {
            perp_cross: 0.0005,
            perp_add: -0.00002,
            spot_cross: 0.0007,
            spot_add: 0.0001,
        },
        vip_tiers: vec![],
        mm_tiers: vec![],
        referral_discount: 0.04,
        referrer_keep: 0.1,
        destination: [0; 20],
        extra_destination_fractions: vec![],
        stake_discount_tiers: vec![],
        weigh_spot_volume_double: false,
    }
}

#[test]
fn both_tags_are_full_words_and_first_rejection_stops() {
    for tag in [0, 1, 2, 3, 0x1_0000_0002, u64::MAX] {
        for changed in [First, Second] {
            let mut visits = vec![];
            let outcome = sample().validate_with_traversal(|side, capture| {
                visits.push(side);
                let (cross, maker) = match side {
                    First => (0.0005, -0.00002),
                    Second => (0.0007, 0.0001),
                };
                assert_eq!((capture.first_cross, capture.last_cross), (cross, cross));
                assert_eq!(capture.min_add, maker);
                assert_eq!((capture.discount, capture.keep), (0.04, 0.1));
                if side == changed { tag } else { 2 }
            });
            assert_eq!(outcome, if tag == 2 { Passed } else { Rejected });
            assert_eq!(
                visits,
                if tag != 2 && changed == First {
                    vec![First]
                } else {
                    vec![First, Second]
                }
            );
        }
    }
}

#[test]
fn floor_failure_skips_its_traversal() {
    let mut schedule = sample();
    schedule.rates.spot_add = -0.00069;
    let mut visits = vec![];
    assert_eq!(
        schedule.validate_with_traversal(|side, _| {
            visits.push(side);
            2
        }),
        Rejected
    );
    assert_eq!(visits, [First]);
    schedule.rates.perp_add = -0.00049;
    assert_eq!(schedule.validate_with_traversal(|_, _| panic!()), Rejected);
}
