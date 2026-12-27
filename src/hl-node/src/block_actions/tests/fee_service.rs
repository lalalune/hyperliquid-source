// SPDX-License-Identifier: MIT
//! RE-004-i3913-node-fees. Synthetic books, real settlement and rollover.
use super::*;

fn configured() -> Ledgers {
    let mut l = with_spot_orders();
    l.spot.token_to_max_supply.insert(1, u64::MAX);
    l.spot_trades.open_pairs.insert(0);
    l.quote_tokens = Some(crate::quote_tokens::QuoteTokenState {
        status: [(0, 0)].into(),
        ..Default::default()
    });
    let t = l.perps.trading.as_mut().unwrap();
    t.terms.fee_rates = [0.0005, 0.0002];
    t.fee_tiers = Some(FeeTiers::new(
        [0.0007, 0.0003],
        vec![VipRow {
            rates: [0.0004, 0.0001, 0.0006, 0.0002],
            ntl_cutoff: 15_000_000,
            staking_keep_frac_for_referrer: 0.5,
        }],
        vec![],
        vec![],
    ));
    l
}
fn buy() -> Step {
    let order = Order {
        asset: 10_000,
        is_buy: true,
        price: Quantity::from_atoms(51_000 * 100).unwrap(),
        size: Quantity::from_atoms(20_000 * 1_000_000).unwrap(),
        reduce_only: false,
        order_type: OrderType::Limit(TimeInForce::Gtc),
        cloid: None,
    };
    Step::Order(perp_ledger::batch(&[order], Grouping::Na, None).unwrap())
}
fn fees(l: &Ledgers, user: Address, time: u64) -> crate::user_fees::UserFees {
    let t = l.perps.trading.as_ref().unwrap();
    t.fee_tiers
        .as_ref()
        .unwrap()
        .user_fees(t.base_rates(), &user, &[], crate::fee_tiers::day(time), &l.spot_trades)
        .unwrap()
}
fn trial() -> Step {
    Step::StartFeeTrial(["0.0004", "0.0001", "0.0006", "0.0002"].map(str::to_owned))
}

#[test]
fn spot_both_sides_and_total_survive_restart() {
    let mut l = configured();
    let now = START + 2;
    let result = at(&mut l, now, vec![(USER, now, buy())]);
    assert!(
        matches!(&result[..],[ActionResult::Placed(rows)] if matches!(rows[..],[Ok(_)])),
        "{result:?}"
    );
    for _ in 0..2 {
        assert_eq!(l.spot_trades.volumes[&USER], (1020, 1020));
        let maker = fees(&l, OWNER, now).daily_user_vlm.pop().unwrap();
        let taker = fees(&l, USER, now).daily_user_vlm.pop().unwrap();
        assert_eq!((maker.user_add, maker.user_cross, maker.exchange), (10.2, 0.0, 10.2));
        assert_eq!((taker.user_add, taker.user_cross, taker.exchange), (0.0, 10.2, 10.2));
        l = Ledgers::decode(ChainName::Testnet, &l.encode()).unwrap();
        at(&mut l, now + 1, vec![]);
    }
}

#[test]
fn trial_duplicate_and_expiry() {
    let mut l = configured();
    let now = START + 2;
    assert_eq!(at(&mut l, now, vec![(USER, now, trial())]), [APPLIED]);
    assert_eq!(
        at(&mut l, now + 1, vec![(USER, now + 1, trial())]),
        [ActionResult::Rejected(0x149)]
    );
    l = Ledgers::decode(ChainName::Testnet, &l.encode()).unwrap();
    let day = 86_400_000;
    assert_eq!(fees(&l, USER, now).trial.unwrap().end_timestamp, START + 14 * day);
    l.referral_links.fees.entry((USER, 0)).or_default().protocol_fee = 71;
    l.spot.token_fees_collected.insert(0, 12);
    let later = START + 15 * day + 60_000;
    at(&mut l, later, vec![]);
    let f = fees(&l, USER, later);
    assert!(f.trial.is_none());
    assert_eq!(l.spot.token_fees_collected[&0], 83);
    assert_eq!(f.next_trial_available_timestamp, Some(START + 105 * day));
    assert_eq!(
        at(&mut l, later + 1, vec![(USER, later + 1, trial())]),
        [ActionResult::Rejected(0x14c)]
    );
}

#[test]
fn trial_spot_fill_and_earned_discount() {
    let mut l = configured();
    let now = START + 2;
    let result = at(&mut l, now, vec![(OWNER, now, trial()), (USER, now + 1, buy())]);
    assert!(
        matches!(&result[..],[ActionResult::Applied,ActionResult::Placed(rows)] if matches!(rows[..],[Ok(_)])),
        "{result:?}"
    );
    // Binary64 subtraction precedes multiplication and truncation at 0x3c15e9a.
    assert_eq!(((0.0003_f64 - 0.0002) * 1_020_000_000.0) as u64, 101_999);
    assert_eq!(l.referral_links.fees[&(OWNER, 0)].protocol_fee, 101_999);
    let t = l.perps.trading.as_mut().unwrap();
    t.fee_tiers.as_mut().unwrap().vip[0].ntl_cutoff = 10_000_000;
    let later = START + 86_400_000 + 60_000;
    at(&mut l, later, vec![]);
    let f = fees(&l, OWNER, later);
    assert!(f.trial.is_none());
    assert_eq!(f.user_spot_cross_rate, 0.0006);
    let cell = &l.referral_links.fees[&(OWNER, 0)];
    assert_eq!((cell.protocol_fee, cell.credit), (0, 101_999));
}

#[test]
fn rejected_trial_and_frozen_order_do_not_change_fees() {
    let mut l = configured();
    let now = START + 2;
    let before = fees(&l, USER, now).json();
    let miss = Step::StartFeeTrial(["0.0003", "0.0001", "0.0006", "0.0002"].map(str::to_owned));
    assert_eq!(
        at(&mut l, now, vec![(USER, now, miss)]),
        [ActionResult::Rejected(0x14a)]
    );
    l.deployment
        .as_mut()
        .unwrap()
        .spot_market
        .as_mut()
        .unwrap()
        .frozen
        .insert(1, [USER].into());
    assert_eq!(
        at(&mut l, now + 1, vec![(USER, now + 1, buy())]),
        [ActionResult::Rejected(FROZEN_TOKEN)]
    );
    assert_eq!(before, fees(&l, USER, now).json());
}
