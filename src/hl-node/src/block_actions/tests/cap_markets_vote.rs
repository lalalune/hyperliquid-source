// SPDX-License-Identifier: MIT
//! RE-010 #3919. `VoteGlobalAction` with the choice `l`, and what blocks do in the markets that it
//! names: RE-010-i3919-cap-markets-vote.
use super::*;
use action_wire::user::nested::global::GlobalVote;
use crate::l1_validators::{Profile, ValidatorStore};
use node115_staking::snapshot_publication::{Member, Moment, Snapshot};

/// Signers 1, 2 and 3 with 40, 30 and 30 of 100.
fn validators() -> ValidatorStore {
    let member = |(n, stake): (u8, u64)| {
        let other = Profile { cold: [n; 20], stakes: [([0xd0; 20], stake)].into() };
        ([n; 32], Member { signer: [n; 20], other })
    };
    let moment = Moment { packed_date: 0, seconds: 0, nanos: 0 };
    let members: BTreeMap<_, _> = [(1, 40), (2, 30), (3, 30)].map(member).into();
    ValidatorStore {
        history: [(0, Snapshot { members: members.clone(), moment })].into(),
        active: members,
        moment,
        period: 86_400.try_into().unwrap(),
        selected_epoch: 0,
        next_epoch: 1,
    }
}

/// Markets 0 and 1, and spot pair 0.
fn ledgers() -> Ledgers {
    let mut ledgers = with_spot_orders();
    let second = PerpMarket { name: "DEF".into(), ..ledgers.perps.markets[0].clone() };
    ledgers.perps.markets.push(second);
    ledgers.l1_validators.store = Some(validators());
    ledgers
}

fn at_cap(ledgers: &Ledgers) -> Vec<u64> {
    ledgers.perps.oi_caps.markets.iter().copied().collect()
}

/// A block at `second`, from the stored form of the state, in which signers 1 and 2 vote. Their
/// nonces are free, as is the order of the assets.
fn vote(ledgers: &mut Ledgers, second: u64, assets: &[u32]) -> [ActionResult; 2] {
    *ledgers = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
    let time = START + 1_000 * second;
    let choice = |assets| {
        let action = GlobalVote::l(assets).encode(ContainerMode::Map).unwrap();
        Step::VoteGlobal(Choice::decode(&action).unwrap())
    };
    let reversed = assets.iter().rev().copied().collect();
    let rows = vec![([1; 20], time, choice(assets.to_vec())), ([2; 20], time, choice(reversed))];
    at(ledgers, time, rows).try_into().unwrap()
}

#[test]
fn stake_alone_replaces_the_set_and_a_refusal_keeps_it() {
    let mut ledgers = ledgers();
    let refused = |tag| [APPLIED, ActionResult::Rejected(tag)];
    let step = [([1; 20], START + 1_000, Step::VoteGlobal(Choice::MarketsAtCap([0].into())))];
    assert_eq!(at(&mut ledgers, START + 1_000, step.into()), [APPLIED]);
    assert!(at_cap(&ledgers).is_empty());

    assert_eq!(vote(&mut ledgers, 2, &[0, 1]), [APPLIED; 2]);
    assert_eq!(at_cap(&ledgers), [0, 1]);
    assert_eq!(vote(&mut ledgers, 3, &[1]), [APPLIED; 2]);
    assert_eq!(at_cap(&ledgers), [1]);
    for (second, (assets, tag)) in (4..).zip([
        (&[0, 2][..], 0x64),
        (&[110_000], 0x64),
        (&[0, 10_000], 0x174),
        (&[10_001], 0x195),
        (&[100_000_000], 0x195),
    ]) {
        assert_eq!(vote(&mut ledgers, second, assets), refused(tag), "{assets:?}");
        assert_eq!(at_cap(&ledgers), [1]);
    }
    let many: Vec<_> = (0..10_001).collect();
    assert_eq!(vote(&mut ledgers, 9, &many), refused(0x158));
    assert_eq!(vote(&mut ledgers, 10, &[]), [APPLIED; 2]);
    assert!(at_cap(&ledgers).is_empty());
}

/// `OWNER` is short and `USER` is long. An order that trades may only close, and none may rest more
/// than 1% beyond the price of 10,000. See RE-010-node115-exchange-perp-caps for the refusals.
#[test]
fn orders_in_a_voted_market_are_restricted() {
    let mut ledgers = ledgers();
    assert_eq!(vote(&mut ledgers, 1, &[0]), [APPLIED; 2]);
    let time = START + 2_000;
    let mut nonce = time;
    let mut place = |user, buy, price, lots| {
        nonce += 1;
        let ActionResult::Placed(rows) = at(&mut ledgers, time, vec![(user, nonce, order(buy, price, lots))]).remove(0)
        else {
            panic!("not an order")
        };
        rows[0].clone().map(|_| ())
    };
    let refused = |reason: u64| Err(OrderError::Market { external: 0, reason: (1 << 63) | reason });
    // The best ask is at 10,000 and the best bid at 9,000.
    assert_eq!(place(USER, true, 10_000, 2_000), refused(11));
    assert_eq!(place(OWNER, true, 10_000, 100_002_000), refused(12));
    assert_eq!(place(OWNER, true, 10_000, 2_000), Ok(()));
    assert_eq!(place(OWNER, false, 9_899, 2_000), refused(13));
    assert_eq!(place(OWNER, false, 9_901, 2_000), Ok(()));
}

/// The step runs once in each period of its guard, and without a period not at all.
#[test]
fn a_voted_market_loses_its_aggressive_orders_when_the_guard_is_due() {
    let run = |bucket_millis| {
        let mut ledgers = ledgers();
        let rows = vec![(OWNER, START + 2, order(false, 10_100, 2_000)), (USER, START + 2, order(true, 9_900, 2_000))];
        at(&mut ledgers, START + 1, rows);
        assert_eq!(vote(&mut ledgers, 2, &[0]), [APPLIED; 2]);
        ledgers.perps.oi_caps.cancel_guard.bucket_millis = bucket_millis;
        // Both bids are now more than 1% above the price.
        ledgers.perps.markets[0].oracle_px = 8_900;
        let prices = |ledgers: &Ledgers| {
            let orders = ledgers.books.get(&0).unwrap().open_orders();
            let mut prices: Vec<_> = orders.iter().map(|order| order.limit_px.0).collect();
            prices.sort_unstable();
            prices
        };
        let before = prices(&ledgers);
        at(&mut ledgers, START + 10_000, vec![]);
        (before, prices(&ledgers), ledgers.perps.oi_caps.cancel_guard.last_bucket)
    };
    let all = vec![9_000, 9_900, 10_000, 10_100, 11_000];
    assert_eq!(run(0), (all.clone(), all.clone(), 0));
    assert_eq!(run(10_000), (all, vec![10_000, 10_100, 11_000], START / 10_000 + 1));
}
