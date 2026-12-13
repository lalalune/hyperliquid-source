//! RE-010-node115-exchange-priority-debit, after the placement collectors.
use exchange::{
    action_dispatch::{
        accounts::AccountState,
        aliases::{AliasRow, AliasTable},
    },
    assets::{Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Token},
    builder_fees::OrderAccounts,
    orchestrator::Exchange,
    placement::{Placement, PlacementFill, PlacementGroup},
    priority_debit::PriorityTotals,
    spot_orders::SpotOrder,
    token_scaling::PERCENT_DIV_BOUND,
    trading::PreparedType,
    Address,
};

const USER: Address = [1; 20];
const OWNER: Address = [2; 20];

fn exchange() -> Exchange {
    let mut ex = Exchange::new();
    ex.end_state.special_token = Some(1);
    ex.spot_meta.tokens = vec![
        SpotTokenMeta {
            sz_decimals: 2,
            wei_decimals: 4
        };
        2
    ];
    ex.spot_meta.universe.push(SpotPairMeta {
        base: Token(1),
        quote: Token(0),
    });
    ex.token_prices.insert(Token(1), 202);
    ex
}

fn accounts() -> OrderAccounts<'static> {
    static USERS: std::collections::BTreeSet<Address> = std::collections::BTreeSet::new();
    OrderAccounts {
        aliases: &AliasTable {
            rows: &[AliasRow {
                key: USER,
                target: OWNER,
                hash: 0,
            }],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        perp_users: &[],
        spot_users: &USERS,
    }
}

#[test]
fn debit_cap_ignores_pending_and_updates_both_alias_rows() {
    let mut ex = exchange();
    let mut state = AccountState::default();
    state.staking.user_balances.insert(OWNER, 1000);
    state.staking.user_balances.insert(USER, 42);
    state.staking.pending_withdrawals.insert(OWNER, 900);
    state.rewards.spot.token_fees_collected.insert(1, 9);
    assert_eq!(
        ex.debit_priority(USER, 1001, false, &accounts(), &mut state),
        Ok(1000)
    );
    assert_eq!(state.staking.user_balances[&OWNER], 0);
    assert_eq!(state.staking.user_balances[&USER], 42);
    assert_eq!(state.staking.pending_withdrawals[&OWNER], 900);
    assert_eq!(state.rewards.spot.token_fees_collected[&1], 1009);
    assert_eq!(
        ex.priority_totals[&USER],
        PriorityTotals {
            paid: 1000,
            quote: 2100,
            alias_net: 2100,
            perp: 2100
        }
    );
    assert_eq!(
        ex.priority_totals[&OWNER],
        PriorityTotals {
            alias_net: -2100,
            ..Default::default()
        }
    );
}

#[test]
fn debit_second_bound_preserves_token_transfer() {
    for (amount, quote) in [
        (PERCENT_DIV_BOUND - 16, PERCENT_DIV_BOUND - 16),
        (PERCENT_DIV_BOUND, 0),
        (u64::MAX, 0),
    ] {
        let mut ex = exchange();
        ex.end_state.special_token = Some(0);
        ex.token_prices.insert(Token(0), 100);
        let mut state = AccountState::default();
        state.staking.user_balances.insert(OWNER, amount);
        assert_eq!(
            ex.debit_priority(OWNER, amount, false, &accounts(), &mut state),
            Ok(amount)
        );
        assert_eq!(
            ex.priority_totals[&OWNER],
            PriorityTotals {
                paid: amount,
                quote,
                alias_net: 0,
                perp: quote as i64
            }
        );
        assert_eq!(state.rewards.spot.token_fees_collected[&0], amount);
    }
}

#[test]
fn debit_signed_and_unsigned_overflow_are_independent() {
    let mut ex = exchange();
    let mut state = AccountState::default();
    state.staking.user_balances.insert(OWNER, 123);
    state
        .rewards
        .spot
        .token_fees_collected
        .insert(1, u64::MAX - 1);
    ex.priority_totals.insert(
        USER,
        PriorityTotals {
            paid: u64::MAX - 1,
            quote: u64::MAX - 1,
            alias_net: i64::MAX - 1,
            perp: i64::MAX - 1,
        },
    );
    ex.priority_totals.entry(OWNER).or_default().alias_net = i64::MIN + 1;
    ex.debit_priority(USER, 123, false, &accounts(), &mut state)
        .unwrap();
    assert_eq!(state.rewards.spot.token_fees_collected[&1], u64::MAX);
    assert_eq!(
        ex.priority_totals[&USER],
        PriorityTotals {
            paid: u64::MAX,
            quote: u64::MAX,
            alias_net: i64::MAX,
            perp: i64::MAX
        }
    );
    assert_eq!(ex.priority_totals[&OWNER].alias_net, i64::MIN);
}

fn order() -> SpotOrder {
    SpotOrder {
        asset: SpotAsset(0),
        side: Side::Bid,
        lots: 1,
        price: 200,
        order_type: PreparedType::Limit(2),
        reduce_only: false,
        client_id: None,
    }
}

#[test]
fn debit_group_uses_post_placement_balance_once() {
    let mut ex = exchange();
    let mut state = AccountState::default();
    state.staking.user_balances.insert(OWNER, 1000);
    let result = ex
        .place_and_settle(
            PlacementGroup {
                user: USER,
                rows: &[order(), order(), order()],
                builder: None,
                bid: 1,
            },
            &accounts(),
            &mut state,
            |ex, state, r| {
                assert!(ex.priority_totals.is_empty());
                if r.index == 1 {
                    return Err(42);
                }
                if r.index == 2 {
                    state.staking.user_balances.insert(OWNER, 123);
                }
                Ok(Placement {
                    oid: r.index as u64,
                    client_id: None,
                    check_resting_priority: true,
                    fills: vec![PlacementFill {
                        asset: r.order.asset,
                        lots: 1,
                        notional: 200,
                        priority: [Some(70), None],
                        second_side: false,
                    }],
                })
            },
        )
        .unwrap();
    assert_eq!(result.priority_total, 140);
    assert_eq!(result.replies[1], Err(42));
    assert_eq!(
        ex.priority_totals[&USER],
        PriorityTotals {
            paid: 123,
            quote: 300,
            alias_net: 300,
            perp: 0
        }
    );
    assert_eq!(state.staking.user_balances[&OWNER], 0);
}

#[test]
fn debit_positive_bid_materializes_empty_rows_even_after_rejections() {
    let mut ex = exchange();
    let mut state = AccountState::default();
    for (token, bid) in [(None, 3), (Some(1), 0), (Some(1), 3)] {
        ex.end_state.special_token = token;
        let result = ex
            .place_and_settle(
                PlacementGroup {
                    user: USER,
                    rows: &[order()],
                    builder: None,
                    bid,
                },
                &accounts(),
                &mut state,
                |_, _, _| Err(42),
            )
            .unwrap();
        assert_eq!(result.replies, [Err(42)]);
        let creates = token.is_some() && bid > 0;
        assert_eq!(state.staking.user_balances.len(), usize::from(creates));
        assert_eq!(
            state.rewards.spot.token_fees_collected.len(),
            usize::from(creates)
        );
        assert_eq!(ex.priority_totals.len(), 2 * usize::from(creates));
    }
}
