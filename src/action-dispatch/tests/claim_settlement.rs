//! Central arm 5, sink 0x2bfb830. No target execution.
use action_dispatch::{
    checks::TradingState,
    claim_rewards::{Fault, Row},
    rewards::RewardLedger,
    selection::DispatchError,
};
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use std::collections::BTreeSet;

const USER: [u8; 20] = [0x21; 20];

fn ledger() -> RewardLedger {
    let mut ledger = RewardLedger::default();
    ledger.spot.tokens = ["USDC", "A", "B", "HYPE", "hype"]
        .into_iter()
        .map(|name| SpotTokenSpec {
            name: name.into(),
            sz_decimals: 0,
            wei_decimals: 0,
        })
        .collect();
    ledger
}

fn row(key: u64, pending: u64) -> Row {
    Row {
        key,
        pending,
        claimed: 0,
    }
}

#[test]
fn writer_completes_before_ledger_and_skips_small_rows() {
    let mut rewards = ledger();
    let mut trade = TradingState::default();
    rewards.rows.insert(USER, vec![row(1, 99_999_999)]);
    assert_eq!(
        rewards.claim(USER, &mut trade),
        Err(DispatchError::Rejected(0xab))
    );
    assert!(trade.users.is_empty());
    assert!(rewards.spot.user_states.is_empty());
    rewards
        .rows
        .get_mut(&USER)
        .unwrap()
        .extend([row(2, 100_000_000), row(5, 1)]);
    assert_eq!(
        rewards.claim(USER, &mut trade),
        Err(DispatchError::RewardState(Fault::MissingMetadata))
    );
    assert_eq!(rewards.rows[&USER][1].claimed, 100_000_000);
    assert!(trade.users.is_empty());
    assert!(rewards.credited_tokens.is_empty());
    assert!(rewards.spot.user_states.is_empty());
    rewards.rows.get_mut(&USER).unwrap().pop();
    rewards
        .rows
        .get_mut(&USER)
        .unwrap()
        .extend([row(4, 100_000_000), row(3, 200_000_000)]);
    rewards.claim(USER, &mut trade).unwrap();
    assert_eq!(rewards.credited_tokens[&USER], BTreeSet::from([3, 4]));
    assert_eq!(rewards.rows[&USER][0].pending, 99_999_999);
    assert_eq!(trade.user_value[&USER], 0);
    assert_eq!(rewards.spot.user_states[&USER][&3].entry_ntl, 200_000_000);
}

#[test]
fn entry_price_fallback_differs_from_account_valuation() {
    let mut rewards = ledger();
    let mut trade = TradingState::default();
    trade.users.insert(USER, Some(false));
    rewards.spot.tokens[0].wei_decimals = 4;
    rewards.spot.tokens[1].wei_decimals = 3;
    rewards.spot.tokens[1].sz_decimals = 2;
    // Scale is 10. The default entry price is 100. Price the entire new
    // total on the first credit, then only the delta on subsequent credits.
    rewards.spot.user_states.entry(USER).or_default().insert(
        1,
        SpotBalance {
            total: 9,
            hold: 3,
            entry_ntl: 0,
        },
    );
    rewards.rows.insert(USER, vec![row(1, 10_000_000)]);
    rewards.valuation_prices.insert(1, 17);
    rewards.claim(USER, &mut trade).unwrap();
    assert_eq!(
        rewards.spot.user_states[&USER][&1],
        SpotBalance {
            total: 10_000_009,
            hold: 3,
            entry_ntl: 100_000_090,
        }
    );
    assert_eq!(trade.user_value[&USER], 17);
    rewards.entry_prices.insert(1, 7);
    rewards.rows.get_mut(&USER).unwrap()[0].pending = 10_000_001;
    rewards.claim(USER, &mut trade).unwrap();
    assert_eq!(rewards.spot.user_states[&USER][&1].entry_ntl, 107_000_090);
    assert_eq!(trade.user_value[&USER], 34);
    rewards.entry_prices.insert(1, 0);
    rewards.rows.get_mut(&USER).unwrap()[0].pending = 10_000_000;
    rewards.claim(USER, &mut trade).unwrap();
    assert_eq!(rewards.spot.user_states[&USER][&1].entry_ntl, 107_000_090);
    assert_eq!(trade.users[&USER], Some(false));
    assert_eq!(trade.user_value[&USER], 51);
}

#[test]
fn ordinary_cap_is_after_the_strict_wide_quotient_guard() {
    let mut rewards = ledger();
    let mut trade = TradingState::default();
    let bound = u64::MAX / 100;
    for (id, amount, expected) in [
        (0, u64::MAX, bound / 10_000),
        (1, bound * 100, 0),
        (1, bound * 100 - 1, (bound - 1) / 10_000),
        (2, bound * 100, 0),
        (2, bound * 100 - 1, 1_000_000_000_000),
        (3, bound * 100 - 1, (bound - 1) / 10_000),
        (4, bound * 100 - 1, 1_000_000_000_000),
    ] {
        rewards.rows.insert(USER, vec![row(id, amount)]);
        rewards
            .valuation_prices
            .insert(id as usize, if id == 0 { u64::MAX } else { 1 });
        trade.user_value.insert(USER, 0);
        rewards.claim(USER, &mut trade).unwrap();
        assert_eq!(trade.user_value[&USER], expected as i64, "{id} {amount}");
    }
    assert_eq!(rewards.spot.user_states[&USER][&0].entry_ntl, 0);
}

#[test]
fn credit_saturates_total_and_counter_and_preserves_entry_on_overflow() {
    let mut rewards = ledger();
    let mut trade = TradingState::default();
    trade.user_value.insert(USER, i64::MAX - 1);
    rewards.spot.user_states.entry(USER).or_default().insert(
        2,
        SpotBalance {
            total: u64::MAX - 7,
            hold: 10,
            entry_ntl: u64::MAX - 1,
        },
    );
    rewards.rows.insert(
        USER,
        vec![row(2, 100_000_000), row(3, u64::MAX), row(4, u64::MAX)],
    );
    rewards.entry_prices.insert(3, 2);
    rewards.entry_prices.insert(4, 2);
    rewards.valuation_prices.insert(2, 1);
    rewards.valuation_prices.insert(3, u64::MAX);
    rewards.spot.tokens[4].wei_decimals = 1;
    rewards.claim(USER, &mut trade).unwrap();
    assert_eq!(
        rewards.spot.user_states[&USER][&2],
        SpotBalance {
            total: u64::MAX,
            hold: 10,
            entry_ntl: u64::MAX - 1,
        }
    );
    assert_eq!(rewards.spot.user_states[&USER][&3].entry_ntl, 0);
    assert_eq!(
        rewards.spot.user_states[&USER][&4].entry_ntl,
        (u64::MAX / 10) * 2
    );
    assert_eq!(trade.user_value[&USER], i64::MAX);
}
