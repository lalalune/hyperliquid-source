//! RE-010-node115-exchange-spot-orders. Cases from 0x2d40ae0 and both timed paths.
use exchange::{
    action_dispatch::{
        accounts::AccountState, aliases::AliasTable, checks::Market, order_batch::Batch,
    },
    action_wire::user::orders::{Builder, Grouping},
    assets::{NoopOverflowSink, Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    builder_fees::OrderAccounts,
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest, UnboundedRiskOracle},
    spot_orders::SpotOrder,
    trading::{OrderContext, OrderError, PreparedType},
};
use OrderError::Status;

fn state() -> (Exchange, OrderContext, AccountState) {
    let mut ex = Exchange::new();
    ex.spot_meta.tokens = [(8, 8), (2, 8), (2, 4)]
        .map(|(sz_decimals, wei_decimals)| SpotTokenMeta {
            sz_decimals,
            wei_decimals,
        })
        .into();
    ex.spot_meta.universe = vec![SpotPairMeta {
        base: Token(1),
        quote: Token(0),
    }];
    ex.spot_orders.quote_halted.insert(Token(0), false);
    let mut s = AccountState::default();
    s.rewards.spot.token_to_max_supply.insert(1, u64::MAX);
    ex.token_prices = [(Token(0), 1), (Token(2), 100)].into();
    ex.end_state.special_token = Some(2);
    let now = ExchangeTime::from_words([0x7fff_d6de, 0, 5]).unwrap();
    let context = OrderContext {
        user: [0x56; 20],
        markets: Default::default(),
        band: 0.25,
        now,
        activation_time: now,
        activation_counter: 0,
        account_mode: 0,
        counter: 0,
        base_counter: 0,
    };
    insert(&mut ex, 5, Side::Ask, 10000);
    insert(&mut ex, 6, Side::Bid, 10000);
    (ex, context, s)
}

fn row(px: u64, lots: u64) -> [u8; 56] {
    let mut r = [0; 56];
    r[9] = 2;
    r[16..24].copy_from_slice(&(px * 100).to_le_bytes());
    r[24..32].copy_from_slice(&(lots * 1_000_000).to_le_bytes());
    r[32..36].copy_from_slice(&10_000_u32.to_le_bytes());
    r[53] = 1;
    r
}

fn submit(
    ex: &Exchange,
    ctx: &OrderContext,
    state: &AccountState,
    batch: &Batch,
) -> Result<Vec<SpotOrder>, OrderError> {
    let accounts = OrderAccounts {
        aliases: &AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        perp_users: &[],
        spot_users: &Default::default(),
    };
    ex.validate_spot_orders(batch, ctx, &accounts, state)
}

fn insert(ex: &mut Exchange, oid: u64, side: Side, price: u64) {
    insert_at(ex, SpotAsset(0), oid, side, price);
}

fn insert_at(ex: &mut Exchange, asset: SpotAsset, oid: u64, side: Side, price: u64) {
    ex.spot_orders
        .book_mut(asset)
        .insert_order(
            InsertOrderRequest {
                oid,
                user: [oid as u8; 20],
                side,
                limit_px: Px(price),
                sz: Sz(1),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: None,
            },
            &mut UnboundedRiskOracle::default(),
            &mut NoopOverflowSink,
        )
        .unwrap();
}

#[test]
fn spot_row_rejections_keep_target_order() {
    let (mut ex, ctx, mut s) = state();
    let mut input = row(10000, 1);
    input[54] = 1;
    s.vaults.rows.insert(ctx.user, Default::default());
    ex.spot_orders.quote_halted.clear();
    s.rewards.spot.token_to_max_supply.clear();
    assert_eq!(
        ex.prepare_spot_order(&row(10000, 0), &ctx, &s),
        Err(Status(0x62))
    );
    assert_eq!(ex.prepare_spot_order(&input, &ctx, &s), Err(Status(0x75)));
    ex.spot_orders.quote_halted.insert(Token(0), false);
    assert_eq!(ex.prepare_spot_order(&input, &ctx, &s), Err(Status(0x103)));
    input[54] = 0;
    assert_eq!(ex.prepare_spot_order(&input, &ctx, &s), Err(Status(0x1d)));
    s.vaults.rows.clear();
    assert_eq!(ex.prepare_spot_order(&input, &ctx, &s), Err(Status(0x6a)));
    s.rewards.spot.token_to_max_supply.insert(1, 1_999_999);
    assert_eq!(ex.prepare_spot_order(&input, &ctx, &s), Err(Status(0x6b)));
    s.rewards.spot.token_to_max_supply.insert(1, 2_000_000);
    let result = ex.prepare_spot_order(&input, &ctx, &s).unwrap();
    assert_eq!(
        (result.asset, result.side, result.price, result.lots),
        (SpotAsset(0), Side::Bid, 10_000, 1)
    );
    assert_eq!(result.order_type, PreparedType::Limit(0));
    ex.spot_orders.classified.insert(Token(1));
    assert_eq!(ex.prepare_spot_order(&input, &ctx, &s), Err(Status(0x195)));
}

#[test]
fn spot_band_uses_last_trade_even_when_zero() {
    let (mut ex, ctx, s) = state();
    ex.spot_orders.books.clear();
    insert(&mut ex, 1, Side::Ask, 10001);
    let accepts = |ex: &Exchange, px| ex.prepare_spot_order(&row(px, 1), &ctx, &s).is_ok();
    // One side and a zero last trade give a reference of 5000.
    assert!(accepts(&ex, 6666));
    assert!(!accepts(&ex, 6667));
    insert(&mut ex, 2, Side::Bid, 10001);
    insert(&mut ex, 3, Side::Bid, 9999);
    assert!(accepts(&ex, 13333));
    assert!(!accepts(&ex, 13334));
    insert(&mut ex, 4, Side::Ask, 10005);
    assert!(accepts(&ex, 13334));
    assert!(!accepts(&ex, 13335));
}

#[test]
fn spot_unsupported_feature_checks_follow_every_row() {
    let (ex, ctx, s) = state();
    let mut trigger = row(10000, 1);
    trigger[9] = 0;
    trigger[..8].copy_from_slice(&1_000_000_u64.to_le_bytes());
    let mut batch = Batch {
        first_market: Market::Spot(0),
        rows: vec![trigger, row(10000, 0)],
        grouping: Grouping::NormalTpsl,
        builder: Some(Builder {
            builder: [0x91; 20],
            fee: 1001,
            shares: vec![],
        }),
    };
    assert_eq!(submit(&ex, &ctx, &s, &batch), Err(Status(0x62)));
    batch.rows.pop();
    assert_eq!(
        submit(&ex, &ctx, &s, &batch),
        Err(OrderError::UnsupportedSpot("Placing trigger orders"))
    );
    batch.rows[0] = row(10000, 1);
    assert_eq!(
        submit(&ex, &ctx, &s, &batch),
        Err(OrderError::UnsupportedSpot("TP/SL"))
    );
    batch.grouping = Grouping::Na;
    assert_eq!(submit(&ex, &ctx, &s, &batch), Err(Status(0x13a)));
}

#[test]
fn spot_builder_cap_and_priority_at_exact_balance() {
    let (mut ex, ctx, mut s) = state();
    let builder = [0x91; 20];
    let batch = Batch {
        first_market: Market::Spot(0),
        rows: vec![row(10000, 1)],
        grouping: Grouping::P(100_000_000),
        builder: Some(Builder {
            builder,
            fee: 1000,
            shares: vec![],
        }),
    };
    ex.builder_approvals
        .insert(ctx.user, [(builder, 1000)].into());
    assert_eq!(
        submit(&ex, &ctx, &s, &batch),
        Err(OrderError::MissingMidpoint { external: 10000 })
    );
    insert(&mut ex, 1, Side::Bid, 9999);
    insert(&mut ex, 2, Side::Ask, 10001);
    s.staking.user_balances.insert(ctx.user, 1_010_008);
    assert_eq!(submit(&ex, &ctx, &s, &batch), Err(Status(0xb8)));
    s.staking.user_balances.insert(ctx.user, 1_010_009);
    let orders = submit(&ex, &ctx, &s, &batch).unwrap();
    assert_eq!(
        ex.spot_priority_requirement(&orders, 100_000_000),
        Ok(1_010_009)
    );
    assert_eq!(s.staking.user_balances[&ctx.user], 1_010_009);
}

// RE-010-node115-exchange-outcome-orders. Opposite books on outcome 41.
fn indexed() -> (Exchange, OrderContext, AccountState) {
    use exchange::action_dispatch::outcome::Outcome;
    let (mut ex, ctx, mut s) = state();
    ex.spot_orders.books.clear();
    ex.spot_meta.tokens.push(ex.spot_meta.tokens[1]);
    ex.spot_meta.universe.push(SpotPairMeta {
        base: Token(3),
        quote: Token(0),
    });
    s.rewards.spot.token_to_max_supply.insert(3, u64::MAX);
    ex.spot_orders.token_outcomes = [(Token(1), 41), (Token(3), 41)].into();
    s.outcomes.token_spot_pairs = [(1, vec![0]), (3, vec![1])].into();
    s.outcomes.outcomes.insert(
        41,
        Outcome {
            tokens: [1, 3],
            ..Default::default()
        },
    );
    (ex, ctx, s)
}

fn indexed_row(price: u64, lots: u64) -> [u8; 56] {
    let mut r = row(price, lots);
    r[32..36].copy_from_slice(&100_000_410_u32.to_le_bytes());
    r
}

#[test]
fn spot_indexed_pair_requires_reverse_mapping_and_live_outcome() {
    use exchange::action_dispatch::outcome::Question;
    let (mut ex, ctx, mut s) = indexed();
    let r = indexed_row(50_000_000, 2);
    assert_eq!(
        ex.prepare_spot_order(&row(50_000_000, 2), &ctx, &s),
        Err(Status(0x195))
    );
    s.outcomes.associations.insert(41, 71);
    s.outcomes.questions.insert(
        71,
        Question {
            fallback: 41,
            ..Default::default()
        },
    );
    ex.outcome.flagged = true;
    assert_eq!(
        ex.prepare_spot_order(&r, &ctx, &s),
        Err(OrderError::OutcomePaused(7))
    );
    ex.outcome.flagged = false;
    assert_eq!(ex.prepare_spot_order(&r, &ctx, &s), Err(Status(0x192)));
    s.outcomes.questions.get_mut(&71).unwrap().fallback = 42;
    assert_eq!(
        ex.prepare_spot_order(&r, &ctx, &s).unwrap().asset,
        SpotAsset(0)
    );
    ex.spot_orders.token_outcomes.remove(&Token(1));
    assert_eq!(ex.prepare_spot_order(&r, &ctx, &s), Err(Status(0x195)));
}

#[test]
fn spot_indexed_minimum_precedes_tick_and_uses_total_balance() {
    use exchange::clearinghouse::spot_clearinghouse::SpotBalance;
    let (ex, ctx, mut s) = indexed();
    let mut r = indexed_row(1_001, 1);
    let minimum = Err(OrderError::MinimumNotional {
        external: 100_000_410,
        quote: Token(0),
        limit_bits: 1.0_f64.to_bits(),
    });
    assert_eq!(ex.prepare_spot_order(&r, &ctx, &s), minimum);
    r[53] = 0;
    let set = |s: &mut AccountState, total| {
        s.rewards
            .spot
            .user_states
            .entry(ctx.user)
            .or_default()
            .insert(
                1,
                SpotBalance {
                    total,
                    hold: 1_000_000,
                    entry_ntl: 0,
                },
            );
    };
    set(&mut s, 2_000_000);
    assert_eq!(ex.prepare_spot_order(&r, &ctx, &s), minimum);
    set(&mut s, 1_999_999);
    assert_eq!(
        ex.prepare_spot_order(&r, &ctx, &s),
        Err(OrderError::Market {
            external: 100_000_410,
            reason: 1 << 63
        })
    );
    assert_eq!(
        ex.prepare_spot_order(&indexed_row(100_000_000, 2), &ctx, &s),
        Err(Status(0x100))
    );
    assert!(ex
        .prepare_spot_order(&indexed_row(99_999_000, 2), &ctx, &s)
        .is_ok());
}

#[test]
fn spot_indexed_prices_combine_both_books_and_fall_back_independently() {
    use exchange::outcome_orders::SpotPrices;
    let (mut ex, _, s) = indexed();
    insert(&mut ex, 1, Side::Bid, 47_000_000);
    insert(&mut ex, 2, Side::Ask, 52_000_000);
    insert_at(&mut ex, SpotAsset(1), 3, Side::Bid, 49_000_000);
    insert_at(&mut ex, SpotAsset(1), 4, Side::Ask, 51_000_000);
    // No trade on side zero. Only the reference falls back.
    assert_eq!(
        ex.spot_order_prices(SpotAsset(0), &s).unwrap(),
        SpotPrices {
            bid: 49_000_000,
            ask: 51_000_000,
            reference: 47_000_000
        }
    );
    insert(&mut ex, 5, Side::Bid, 50_000_000);
    insert(&mut ex, 6, Side::Ask, 50_000_000);
    assert_eq!(
        ex.spot_order_prices(SpotAsset(0), &s).unwrap(),
        SpotPrices {
            bid: 49_000_000,
            ask: 51_000_000,
            reference: 50_500_000
        }
    );
    ex.spot_orders.token_outcomes.insert(Token(3), 42);
    assert_eq!(
        ex.spot_order_prices(SpotAsset(0), &s).unwrap(),
        SpotPrices {
            bid: 47_000_000,
            ask: 52_000_000,
            reference: 50_000_000
        }
    );
}

#[test]
fn gate_spot_pair_check_precedes_execution_and_priority_follows_replies() {
    use exchange::{
        placement::{Placement, PlacementFill},
        placement_gate::{PlacementCounters, PlacementEvent, PlacementMetrics},
        priority_debit::PriorityTotals,
    };
    let (mut ex, context, mut state) = state();
    let accounts = OrderAccounts {
        aliases: &AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        perp_users: &[],
        spot_users: &Default::default(),
    };
    let mut observed = Vec::new();
    let mut record = |e: PlacementEvent| observed.push(e.result);
    let mut batch = Batch {
        first_market: Market::Spot(0),
        rows: vec![row(10000, 1)],
        grouping: Grouping::Na,
        builder: None,
    };
    let rejected = ex
        .submit_spot_orders(
            &batch,
            &context,
            &accounts,
            &mut state,
            Some(&mut record),
            |_, _, _| panic!(),
        )
        .unwrap();
    assert_eq!(
        rejected.replies,
        [Err(OrderError::SpotAssetOutOfRange(SpotAsset(0)))]
    );
    assert_eq!(rejected.replies[0].unwrap_err().status(), Some(0x66));
    assert_eq!(
        ex.placement_counters,
        PlacementCounters {
            attempts: 1,
            successes: 0
        }
    );
    ex.spot_orders.placement_pairs.insert(SpotAsset(0));
    insert(&mut ex, 1, Side::Bid, 9999);
    insert(&mut ex, 2, Side::Ask, 10001);
    batch.grouping = Grouping::P(100_000_000);
    state.staking.user_balances.insert(context.user, 1_010_008);
    assert_eq!(
        ex.submit_spot_orders(
            &batch,
            &context,
            &accounts,
            &mut state,
            None,
            |_, _, _| panic!()
        ),
        Err(Status(0xb8))
    );
    assert_eq!(ex.placement_counters.attempts, 1);
    state.staking.user_balances.insert(context.user, 1_010_009);
    let placed = ex
        .submit_spot_orders(
            &batch,
            &context,
            &accounts,
            &mut state,
            Some(&mut record),
            |ex, state, r| {
                assert_eq!(r.bid, 100_000_000);
                assert_eq!(state.staking.user_balances[&r.user], 1_010_009);
                assert_eq!(ex.placement_counters.attempts, 2);
                insert(ex, 3, Side::Ask, 10000);
                Ok(Placement {
                    oid: 33,
                    client_id: None,
                    check_resting_priority: true,
                    fills: vec![PlacementFill {
                        asset: r.order.asset,
                        lots: 1,
                        notional: 10000,
                        priority: [None, Some(123)],
                        second_side: true,
                    }],
                })
            },
        )
        .unwrap();
    assert_eq!(placed.priority_total, 123);
    assert_eq!(placed.replies[0].unwrap().oid, 33);
    assert_eq!(state.staking.user_balances[&context.user], 1_009_886);
    assert_eq!(state.rewards.spot.token_fees_collected[&2], 123);
    assert_eq!(
        ex.priority_totals[&context.user],
        PriorityTotals {
            paid: 123,
            quote: 200,
            alias_net: 0,
            perp: 0
        }
    );
    assert_eq!(
        observed,
        [
            Err(OrderError::SpotAssetOutOfRange(SpotAsset(0))),
            Ok(PlacementMetrics {
                side: Side::Bid,
                notional: 0.0001,
                relative_midpoint: Some(9999.0 / 10000.0 - 1.0)
            })
        ]
    );
}

// RE-010 #3919, post-placement check at 0x3c090e0.
#[test]
fn paired_reply_checks_all_sizes_before_tag_but_only_after_reverse_lookup() {
    use exchange::{
        assets::{OverflowKind, RecordingOverflowSink},
        placement::{Placement, PlacementFill},
    };
    let (mut ex, ctx, mut s) = indexed();
    let mut order = ex
        .prepare_spot_order(&indexed_row(50_000_000, 2), &ctx, &s)
        .unwrap();
    let mut reply = Placement {
        oid: 9,
        client_id: None,
        check_resting_priority: false,
        fills: [u64::MAX, 1, 1]
            .into_iter()
            .map(|lots| PlacementFill {
                asset: SpotAsset(0),
                lots,
                notional: 0,
                priority: [None; 2],
                second_side: false,
            })
            .collect(),
    };
    insert_at(&mut ex, SpotAsset(1), 7, Side::Ask, 100_000_001);
    let mut sink = RecordingOverflowSink::default();
    order.lots = 0;
    assert_eq!(
        ex.spot_pair_reply_status(&order, Some(&reply), &s, &mut sink),
        Ok(5)
    );
    assert_eq!(sink.events, [OverflowKind::UnsignedAdd; 2]);
    assert_eq!(
        ex.spot_pair_reply_status(&order, None, &s, &mut sink),
        Ok(8)
    );
    order.lots = 2;
    reply.fills[0].asset = SpotAsset(1);
    assert_eq!(
        ex.spot_pair_reply_status(&order, Some(&reply), &s, &mut sink),
        Ok(0x25)
    );
    s.outcomes.outcomes.clear();
    assert_eq!(
        ex.spot_pair_reply_status(&order, Some(&reply), &s, &mut sink),
        Ok(4)
    );
    ex.spot_orders.token_outcomes.clear();
    assert_eq!(
        ex.spot_pair_reply_status(&order, Some(&reply), &s, &mut sink),
        Ok(3)
    );
    assert_eq!(sink.events, [OverflowKind::UnsignedAdd; 6]);
}

#[test]
fn paired_reply_defaults_to_second_book_and_keeps_first_failure() {
    let (mut ex, ctx, mut s) = indexed();
    let order = ex
        .prepare_spot_order(&indexed_row(50_000_000, 2), &ctx, &s)
        .unwrap();
    let check = |ex: &Exchange, s: &AccountState| {
        ex.spot_pair_reply_status(&order, None, s, &mut NoopOverflowSink)
    };
    insert_at(&mut ex, SpotAsset(1), 8, Side::Bid, 100_000_000);
    insert_at(&mut ex, SpotAsset(1), 9, Side::Ask, 100_000_001);
    assert_eq!(check(&ex, &s), Ok(9));
    s.outcomes.token_spot_pairs.insert(1, vec![0, 1]);
    ex.spot_orders.token_outcomes.remove(&Token(3));
    assert_eq!(check(&ex, &s), Ok(0));
    s.outcomes.token_spot_pairs.insert(1, vec![0]);
    ex.spot_orders.token_outcomes.insert(Token(3), 41);
    s.outcomes.outcomes.get_mut(&41).unwrap().tokens.reverse();
    assert_eq!(check(&ex, &s), Ok(0x25));
}

#[test]
fn paired_reply_rechecks_peer_metadata_only_for_nonzero_levels() {
    use exchange::placement::Placement;
    let (mut ex, ctx, mut s) = indexed();
    let order = ex
        .prepare_spot_order(&indexed_row(50_000_000, 2), &ctx, &s)
        .unwrap();
    let empty = Placement {
        oid: 10,
        client_id: None,
        check_resting_priority: false,
        fills: vec![],
    };
    let check = |ex: &Exchange, s: &AccountState| {
        ex.spot_pair_reply_status(&order, Some(&empty), s, &mut NoopOverflowSink)
    };
    ex.spot_orders.token_outcomes.remove(&Token(3));
    assert_eq!(check(&ex, &s), Ok(0x25));
    insert_at(&mut ex, SpotAsset(1), 7, Side::Ask, 99_999_999);
    assert_eq!(check(&ex, &s), Ok(3));
    ex.spot_orders.token_outcomes.insert(Token(3), 42);
    assert_eq!(check(&ex, &s), Ok(4));
    s.outcomes.outcomes.insert(
        42,
        exchange::action_dispatch::outcome::Outcome {
            tokens: [3, 3],
            ..Default::default()
        },
    );
    assert_eq!(check(&ex, &s), Ok(1));
    ex.spot_orders.token_outcomes.insert(Token(3), 41);
    assert_eq!(check(&ex, &s), Ok(0x25));
    s.outcomes.token_spot_pairs.insert(3, vec![2]);
    assert_eq!(check(&ex, &s), Err(OrderError::InvalidLayout));
}
