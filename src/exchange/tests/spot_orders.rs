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
                builder: None,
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
        ex.spot_priority_requirement(&orders, 100_000_000, &s),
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
fn spot_indexed_priority_missing_midpoint_keeps_outcome_asset_id() {
    let (ex, ctx, s) = indexed();
    // indexed() clears the books, so the priority path has no midpoint.
    // The rejection must name the submitted outcome id (100_000_000 +
    // 41 * 10 + side 0), not the spot encoding of pair 0 (10_000).
    let batch = Batch {
        first_market: Market::Spot(0),
        rows: vec![indexed_row(50_000_000, 2)],
        grouping: Grouping::P(1),
        builder: None,
    };
    assert_eq!(
        submit(&ex, &ctx, &s, &batch),
        Err(OrderError::MissingMidpoint {
            external: 100_000_410
        })
    );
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

#[test]
fn spot_shortfall_snapshots_all_calls_before_the_first_cancellation() {
    use exchange::{action_dispatch::selection::HandlerContext, spot_preprocess::SpotPreprocess};
    let (mut ex, ctx, mut state) = state();
    let user = ctx.user;
    ex.spot_orders.cancel_on_shortfall = true;
    ex.spot_orders.request_counts.insert(user, u64::MAX - 1);
    for oid in [39, 15, 90] {
        ex.spot_orders
            .book_mut(SpotAsset(0))
            .append_resting(
                &InsertOrderRequest {
                    builder: None,
                    oid,
                    user,
                    side: Side::Bid,
                    limit_px: Px(10),
                    sz: Sz(10),
                    tif: Tif::Gtc,
                    reduce_only: false,
                    timestamp: 0,
                    cloid: None,
                },
                Sz(10),
                None,
                &mut NoopOverflowSink,
            )
            .unwrap();
    }
    let row = state
        .rewards
        .spot
        .user_states
        .entry(user)
        .or_default()
        .entry(0)
        .or_default();
    row.total = 400;
    row.hold = 300;
    let order = SpotOrder {
        lots: 10,
        price: 11,
        order_type: PreparedType::Limit(1),
        asset: SpotAsset(0),
        side: Side::Bid,
        reduce_only: false,
        client_id: None,
    };
    let handler = HandlerContext {
        transfer_classes: [(user, 1)].into(),
        ..Default::default()
    };
    let inputs = || SpotPreprocess {
        user,
        now: ctx.now,
        handler: &handler,
        present: true,
    };
    let mut calls = Vec::new();
    ex.preprocess_spot_order(&order, &mut state, inputs(), |ex, s, c| {
        assert_eq!(ex.spot_orders.request_counts[&user], u64::MAX);
        calls.push((c.oid, c.code));
        if c.oid == 39 {
            return Err(Status(0xc9));
        }
        ex.spot_orders
            .book_mut(c.asset)
            .cancel_order(&user, c.oid, &mut NoopOverflowSink)
            .unwrap();
        s.rewards
            .spot
            .user_states
            .get_mut(&user)
            .unwrap()
            .get_mut(&0)
            .unwrap()
            .hold -= 100;
        Ok(())
    })
    .unwrap();
    assert_eq!(calls, [(15, 39), (39, 39), (90, 39)]);
    assert_eq!(
        ex.spot_orders.books[&SpotAsset(0)].user_order_ids(&user),
        [39]
    );
    ex.preprocess_spot_order(&order, &mut state, inputs(), |_, _, _| panic!())
        .unwrap();
}

// RE-010-node115-exchange-spot-removal. A recursive removal makes a
// later cancellation miss, while the original list length is charged.
#[test]
fn spot_shortfall_releases_holds_before_the_market_can_reject() {
    use exchange::{
        action_dispatch::{
            account_preparation::Ledgers,
            aliases::Overrides,
            selection::{Admission, HandlerContext},
            set_referrer::Moment,
        },
        orderbook::OrderRelations,
        placement::PlacementRequest,
    };
    let (mut ex, ctx, mut accounts) = state();
    let asset = SpotAsset(0);
    let user = ctx.user;
    ex.spot_orders.cancel_on_shortfall = true;
    ex.open_orders.counts.insert(user, 4);
    let book = ex.spot_orders.book_mut(asset);
    for (oid, side, lots) in [
        (17, Side::Bid, 3),
        (15, Side::Bid, 2),
        (19, Side::Bid, 1),
        (21, Side::Ask, 2),
    ] {
        book.append_resting(
            &InsertOrderRequest {
                builder: None,
                oid,
                user,
                side,
                limit_px: Px(10000),
                sz: Sz(8),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 1,
                cloid: None,
            },
            Sz(lots),
            None,
            &mut NoopOverflowSink,
        )
        .unwrap();
    }
    book.find_order_mut(&user, 15).unwrap().child_oids.push(17);
    book.find_order_mut(&user, 17).unwrap().parent_oid = Some(15);
    let balance = accounts
        .rewards
        .spot
        .user_states
        .entry(user)
        .or_default()
        .entry(0)
        .or_default();
    balance.total = 62000;
    balance.hold = 60000;
    let mut gate = Admission {
        overrides: Overrides::Tree(&Default::default()),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        restricted: &Default::default(),
        selector: &Default::default(),
        state: &mut Default::default(),
        accounts: &mut accounts,
    };
    let handler = HandlerContext {
        now: Moment::new(719163, 25, 456),
        transfer_classes: [(user, 1)].into(),
        ..Default::default()
    };
    let order = SpotOrder {
        asset,
        side: Side::Bid,
        price: 10000,
        lots: 1,
        reduce_only: false,
        client_id: None,
        order_type: PreparedType::Limit(2),
    };
    let request = PlacementRequest {
        index: 0,
        user,
        order: &order,
        builder: None,
        bid: 0,
    };
    let reply = ex.place_in_account(
        &request,
        &mut gate,
        &handler,
        &mut Ledgers::default(),
        |ex, gate, _, _| {
            assert_eq!(gate.accounts.outcomes.split_count, 1);
            assert_eq!(ex.spot_orders.request_counts[&user], 3);
            assert_eq!(
                ex.spot_orders.request_times[&user].words(),
                [0xf6401a, 25, 456]
            );
            let book = &ex.spot_orders.books[&asset];
            assert_eq!(book.user_order_ids(&user), [21]);
            assert_eq!(ex.open_orders.counts[&user], 1);
            let balance = &gate.accounts.rewards.spot.user_states[&user][&0];
            assert_eq!((balance.total, balance.hold), (62000, 0));
            Err(Status(0x69))
        },
    );
    assert_eq!(reply, Err(Status(0x69)));
    assert_eq!(gate.accounts.outcomes.split_count, 0);
    assert_eq!(gate.accounts.rewards.spot.user_states[&user][&0].hold, 0);
    assert_eq!(gate.accounts.rewards.credited_tokens[&user], [0].into());
    assert_eq!(ex.spot_orders.books[&asset].user_order_ids(&user), [21]);
}

// RE-010-node115-exchange-spot-description. Pair zero is indexed when
// the base token resolves to an outcome.
#[test]
fn spot_status_preserves_removed_terms_and_distinguishes_twap_closure() {
    use exchange::{
        spot_preprocess::SpotCancellation,
        spot_status::{SpotOrderKind, SpotOrderView},
    };
    let (mut ex, ctx, mut accounts) = indexed();
    let asset = SpotAsset(0);
    let user = ctx.user;
    let book = ex.spot_orders.book_mut(asset);
    book.append_resting(
        &InsertOrderRequest {
            builder: None,
            user,
            oid: 15,
            side: Side::Ask,
            limit_px: Px(125000),
            sz: Sz(750),
            tif: Tif::Alo,
            reduce_only: false,
            timestamp: 137,
            cloid: Some([19; 16]),
        },
        Sz(125),
        None,
        &mut NoopOverflowSink,
    )
    .unwrap();
    let removed = ex
        .cancel_spot_order(
            &mut accounts,
            SpotCancellation {
                user,
                asset,
                oid: 15,
                code: 39,
            },
            ctx.now,
            &mut NoopOverflowSink,
        )
        .unwrap()
        .pop()
        .unwrap();
    let status = ex
        .spot_removal_status(&accounts, &removed, SpotOrderKind::TwapSlice)
        .unwrap();
    assert_eq!((status.user, status.code, status.time), (user, 39, ctx.now));
    assert_eq!(status.order.symbol, "#410");
    assert_eq!(status.order.kind.trigger_label(), "Triggered");
    assert_eq!(status.order.kind.name(), "Twap Slice");
    assert_eq!(status.order.timestamp, 137);
    assert_eq!(status.order.tif, Tif::Alo);
    assert_eq!(status.order.client_id, Some([19; 16]));
    assert_eq!(
        (
            status.order.price,
            status.order.remaining,
            status.order.original
        ),
        (0.125, 1.25, 7.5)
    );
    let row = SpotOrderView {
        order: &removed.order,
        asset,
        tif: removed.tif,
        kind: SpotOrderKind::TwapSlice,
        unspecified: false,
    };
    assert_eq!(
        ex.spot_closure_status(&accounts, row, ctx.now).unwrap(),
        None
    );
    ex.spot_orders.token_outcomes.clear();
    let normal = ex
        .spot_closure_status(
            &accounts,
            SpotOrderView {
                kind: SpotOrderKind::Limit,
                ..row
            },
            ctx.now,
        )
        .unwrap()
        .unwrap();
    assert_eq!(normal.code, 1);
    assert_eq!(normal.order.symbol, "PURR/USDC");
    assert_eq!(normal.order.kind.trigger_label(), "N/A");
}

// Combine routing case one with a post-market ratio failure. Reuse the original
// request to check that the reset survives the end of the adjusted call.
#[test]
fn spot_adjusted_failure_disables_borrow_before_the_next_request() {
    adjusted_ask_reset(false);
}

#[test]
fn spot_batch_borrow_reset_is_visible_to_the_next_row() {
    adjusted_ask_reset(true);
}

fn adjusted_ask_reset(through_batch: bool) {
    use exchange::{
        action_dispatch::{
            account_preparation::{
                borrow_lend::{Plan, Settings},
                Blp, Ledgers,
            },
            account_windows::Limits,
            aliases::Overrides,
            selection::{Admission, DispatchError, HandlerContext},
        },
        assets::{OverflowKind, OverflowSink},
        placement::PlacementRequest,
        spot_adjusted::{SpotHealth, SpotRatio, SpotSettlement},
        spot_borrow::{BorrowHealth, BorrowTerms, SpotBorrowRisk},
        spot_routing::SpotRouting,
        Address,
    };
    use std::collections::BTreeMap;
    struct Tokens(BTreeMap<usize, u64>);
    impl Blp for Tokens {
        fn tokens(&self) -> &BTreeMap<usize, u64> {
            &self.0
        }
        fn balances(&self, _: Address, _: usize) -> Option<[u64; 2]> {
            Some([1, 0])
        }
        fn adjust(&mut self, state: &mut AccountState, user: Address, token: usize, mode: u8) {
            assert_eq!(mode, 2);
            assert_eq!((token as u64) + 1, state.windows.moves);
            let balance = state
                .rewards
                .spot
                .user_states
                .get_mut(&user)
                .unwrap()
                .get_mut(&1)
                .unwrap();
            assert_eq!(balance.total, 301 - token as u64);
            balance.total -= 1;
        }
    }
    struct Risk;
    impl SpotBorrowRisk for Risk {
        fn health(&mut self, _: Address) -> Result<BorrowHealth, u8> {
            Ok(BorrowHealth {
                exposure: 100,
                limit_20: 100,
                limit_28: 110,
            })
        }
        fn amount(&mut self, _: Address, _: Token) -> Result<u64, u8> {
            Ok(100)
        }
        fn terms(
            &mut self,
            _: Address,
            _: SpotAsset,
            _: Token,
            _: Token,
        ) -> Result<Option<BorrowTerms>, u8> {
            Ok(Some(BorrowTerms {
                lot_bound: Some(49),
                floor: 10_000_001,
                ceiling: 20_000_000,
                required: 101,
            }))
        }
    }
    struct Settlement;
    impl OverflowSink for Settlement {
        fn report(&mut self, _: OverflowKind) {
            unreachable!()
        }
    }
    impl SpotSettlement<Ledgers<'_>> for Settlement {
        type Update = ();
        fn ratio(
            &mut self,
            state: &AccountState,
            _: &Ledgers<'_>,
            user: Address,
        ) -> Result<SpotRatio, u8> {
            match state.rewards.spot.user_states[&user][&1].total {
                200 => Ok(SpotRatio {
                    denominator: 100,
                    numerator: 130,
                }),
                299 => Err(7),
                other => panic!("ratio at unexpected balance {other}"),
            }
        }
        fn health(
            &mut self,
            state: &AccountState,
            _: &Ledgers<'_>,
            user: Address,
        ) -> Result<SpotHealth, u8> {
            assert_eq!(
                state.rewards.spot.user_states[&user][&1].total,
                if state.windows.moves == 0 { 200 } else { 299 }
            );
            Ok(SpotHealth {
                exposure: 100,
                limit: 120,
                extra: 0,
            })
        }
        fn withdraw(
            &mut self,
            _: &AccountState,
            _: &Ledgers<'_>,
            _: Address,
            base: Token,
            required: u64,
        ) -> Result<Option<Plan<()>>, u8> {
            assert_eq!((base, required), (Token(1), 101));
            Ok(Some(Plan {
                amount: required,
                check_spot: false,
                update: (),
            }))
        }
        fn apply(
            &mut self,
            state: &mut AccountState,
            _: &mut Ledgers<'_>,
            user: Address,
            base: Token,
            plan: Plan<()>,
        ) {
            state
                .rewards
                .spot
                .user_states
                .get_mut(&user)
                .unwrap()
                .get_mut(&(base.0 as usize))
                .unwrap()
                .total += plan.amount;
        }
        fn ratio_decreased(&mut self, _: &AccountState, _: Address) {
            unreachable!()
        }
    }
    let (mut ex, ctx, mut accounts) = state();
    let user = ctx.user;
    ex.spot_meta.tokens[1] = SpotTokenMeta {
        sz_decimals: 0,
        wei_decimals: 1,
    };
    let balance = accounts
        .rewards
        .spot
        .user_states
        .entry(user)
        .or_default()
        .entry(1)
        .or_default();
    balance.total = 200;
    balance.hold = 100;
    let mut gate = Admission {
        overrides: Overrides::Tree(&Default::default()),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        restricted: &Default::default(),
        selector: &Default::default(),
        state: &mut Default::default(),
        accounts: &mut accounts,
    };
    let mut handler = HandlerContext {
        transfer_classes: [(user, 4)].into(),
        borrow_lend: Some(Settings {
            enabled: true,
            block_borrow_and_withdraw: false,
            block_borrow: false,
            require_supply_liquidity: false,
            limits: Limits {
                periods_ms: [1; 2],
                maxima: [0; 2],
            },
        }),
        ..Default::default()
    };
    let mut tokens = Tokens([(0, 0), (1, 0)].into());
    let mut book = Ledgers {
        blp: Some(&mut tokens),
        ..Default::default()
    };
    if through_batch {
        use exchange::{spot_batch::SpotBatchContext, spot_book_replies::SpotBookReason};
        ex.spot_orders.books.clear();
        ex.spot_orders.placement_pairs.insert(SpotAsset(0));
        insert(&mut ex, 5, Side::Ask, 10_100_000);
        insert(&mut ex, 6, Side::Bid, 9_900_000);
        // Base size decimals zero and quote wei decimals eight.
        let mut ask = row(100_000, 10_000);
        ask[0] = 1;
        ask[53] = 0;
        let input = Batch {
            first_market: Market::Spot(0),
            rows: vec![ask, ask],
            grouping: Grouping::Na,
            builder: None,
        };
        let access = OrderAccounts {
            aliases: &AliasTable {
                rows: &[],
                controls: &[],
                buckets: &[],
                seeds: [0; 2],
            },
            perp_users: &[],
            spot_users: &Default::default(),
        };
        let mut visited = Vec::new();
        let result = ex
            .execute_spot_batch(
                &input,
                &access,
                SpotBatchContext {
                    order: &ctx,
                    admission: &mut gate,
                    handler: &mut handler,
                    book: &mut book,
                    maker_builders: &mut Default::default(),
                    priority_alo: false,
                    risk: &mut Risk,
                    settlement: &mut Settlement,
                    borrow_sink: &mut NoopOverflowSink,
                },
                None,
                &mut NoopOverflowSink,
                |_, gate, index, placement| {
                    visited.push(index);
                    assert_eq!(gate.accounts.rewards.spot.user_states[&user][&1].total, 301);
                    assert_eq!(gate.accounts.outcomes.split_count, 0);
                    assert_eq!(
                        SpotBookReason::try_from(placement.reply.unwrap_err()),
                        Ok(SpotBookReason::Market((1 << 63) | 8))
                    );
                },
            )
            .unwrap();
        assert_eq!(visited, [0]);
        assert_eq!(
            result.replies,
            [
                Err(OrderError::AccountState(DispatchError::BorrowLend(12))),
                Err(OrderError::AccountState(DispatchError::InvalidReference(
                    0x728
                ))),
            ]
        );
        assert_eq!(gate.accounts.rewards.spot.user_states[&user][&1].total, 299);
        assert!(!handler.borrow_lend.unwrap().enabled);
        assert!(gate.is_restricted(&user));
        assert_eq!(ex.placement_counters.attempts, 2);
        assert_eq!(ex.placement_counters.successes, 0);
        return;
    }
    let order = SpotOrder {
        lots: 100,
        price: 10_000_000,
        asset: SpotAsset(0),
        side: Side::Ask,
        client_id: Some(std::array::from_fn(|i| 16 + i as u8)),
        reduce_only: false,
        order_type: PreparedType::Limit(1),
    };
    let request = PlacementRequest {
        index: 3,
        user,
        order: &order,
        builder: None,
        bid: 47,
    };
    let mut reported = false;
    let error = ex
        .execute_spot_placement(
            &request,
            &mut gate,
            SpotRouting {
                handler: &mut handler,
                book: &mut book,
                risk: &mut Risk,
                sink: &mut NoopOverflowSink,
                extra_present: true,
            },
            &mut Settlement,
            |ex, gate, _, row, flag| {
                assert_eq!(gate.accounts.outcomes.split_count, 0);
                assert_eq!((row.index, row.bid, row.user), (3, 47, user));
                assert!(!flag);
                assert_eq!(gate.accounts.rewards.spot.user_states[&user][&1].total, 301);
                assert_eq!(
                    *row.order,
                    SpotOrder {
                        lots: 50,
                        price: 10_000_001,
                        ..order
                    }
                );
                let rejected = ex
                    .dispatch_spot_book::<()>(
                        row,
                        gate,
                        flag,
                        |_, _, _, _| Err([9, 12, 13, 14]),
                        |_, _, pending| assert!(pending.is_empty()),
                        |_, _, _| unreachable!(),
                    )
                    .unwrap_err();
                assert_eq!(rejected.status(), Some(0xc8));
                Err(rejected)
            },
            |gate, handler, code| {
                assert_eq!(code, 9);
                assert_eq!(gate.accounts.windows.moves, 2);
                assert_eq!(gate.accounts.rewards.spot.user_states[&user][&1].total, 299);
                assert!(gate.is_restricted(&user));
                assert!(!handler.borrow_lend.unwrap().enabled);
                reported = true;
            },
        )
        .unwrap_err();
    assert!(reported);
    assert!(ex.outcome.affected.contains(&user));
    assert_eq!(
        error,
        OrderError::AccountState(DispatchError::BorrowLend(12))
    );
    assert_eq!(error.status(), Some(0xf1));
    assert_eq!(gate.accounts.windows.accepted, 0);
    // No limits are configured for class four, so the next ordinary
    // request must stop at the window check before touching the market.
    let error = ex
        .execute_spot_placement(
            &request,
            &mut gate,
            SpotRouting {
                handler: &mut handler,
                book: &mut book,
                risk: &mut Risk,
                sink: &mut NoopOverflowSink,
                extra_present: true,
            },
            &mut Settlement,
            |_, _, _, _, _| unreachable!(),
            |_, _, _| unreachable!(),
        )
        .unwrap_err();
    assert_eq!(
        error,
        OrderError::AccountState(DispatchError::InvalidReference(0x728))
    );
}

// RE-010-node115-exchange-spot-pretrade. Both the fixed set and a
// broken inverse mapping reject before either market operation.
#[test]
fn spot_book_choice_caps_the_local_row_and_reports_before_restricting() {
    use exchange::{
        action_dispatch::{aliases::Overrides, selection::Admission},
        placement::PlacementRequest,
        spot_pretrade::SpotPretrade,
    };
    let (mut ex, ctx, mut accounts) = indexed();
    let user = ctx.user;
    let mut gate = Admission {
        overrides: Overrides::Tree(&Default::default()),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        restricted: &Default::default(),
        selector: &Default::default(),
        state: &mut Default::default(),
        accounts: &mut accounts,
    };
    let order = SpotOrder {
        asset: SpotAsset(0),
        price: 100_000_000,
        side: Side::Ask,
        lots: 2,
        order_type: PreparedType::Limit(1),
        client_id: Some([43; 16]),
        reduce_only: false,
    };
    let request = PlacementRequest {
        index: 0,
        user,
        order: &order,
        builder: None,
        bid: 0,
    };
    let paired = ex.dispatch_spot_book::<()>(
        &request,
        &mut gate,
        false,
        |_, _, _, _| unreachable!(),
        |_, _, _| unreachable!(),
        |_, _, _| unreachable!(),
    );
    assert_eq!(
        paired,
        Ok(SpotPretrade::Paired {
            order: SpotOrder {
                price: 99_999_000,
                ..order
            },
            books: [SpotAsset(1), SpotAsset(0)]
        })
    );
    assert_eq!(request.order.price, 100_000_000);
    gate.accounts
        .outcomes
        .token_spot_pairs
        .insert(3, vec![1, 1]);
    let mut seen = 0;
    let error = ex.dispatch_spot_book::<()>(
        &request,
        &mut gate,
        false,
        |_, _, _, _| unreachable!(),
        |_, _, _| unreachable!(),
        |outcome, gate, code| {
            assert!(outcome.flagged && gate.accounts.outcomes.paused);
            assert!(!outcome.affected.contains(&user));
            assert!(!gate.is_restricted(&user));
            seen = code;
        },
    );
    assert_eq!(seen, 4);
    assert_eq!(error, Err(Status(0x155)));
    assert!(ex.outcome.affected.contains(&user) && gate.is_restricted(&user));
    assert_eq!(
        ex.prepare_spot_order(&indexed_row(50_000_000, 2), &ctx, gate.accounts),
        Err(OrderError::OutcomePaused(7))
    );
}

#[test]
fn spot_book_rechecks_prices_and_halt_before_priority_and_id_allocation() {
    use exchange::placement::PlacementRequest;
    let (mut ex, ctx, state) = state();
    ex.next_order_id = 777;
    ex.spot_orders.books.clear();
    let order = SpotOrder {
        asset: SpotAsset(0),
        lots: 20_000,
        price: 50_000,
        side: Side::Bid,
        order_type: PreparedType::Limit(0),
        client_id: Some([42; 16]),
        reduce_only: false,
    };
    let request = PlacementRequest {
        index: 0,
        order: &order,
        user: ctx.user,
        builder: None,
        bid: 1,
    };
    let market = |code| {
        Err(OrderError::Market {
            external: 10_000,
            reason: (1_u64 << 63) | code,
        })
    };
    assert_eq!(
        ex.allocate_spot_limit(&request, &state, ctx.now, false),
        market(25)
    );
    insert(&mut ex, 8, Side::Ask, 50_000);
    ex.spot_orders.quote_halted.clear();
    assert_eq!(
        ex.allocate_spot_limit(&request, &state, ctx.now, false),
        market(23)
    );
    ex.spot_orders.quote_halted.insert(Token(0), false);
    assert_eq!(
        ex.allocate_spot_limit(&request, &state, ctx.now, false),
        Err(OrderError::PostOnlyCross {
            external: 10_000,
            bid_bits: 0,
            ask_bits: 0.05_f64.to_bits()
        })
    );
    assert_eq!(ex.next_order_id, 777);
    ex.spot_orders.books.clear();
    let accepted = ex
        .allocate_spot_limit(&request, &state, ctx.now, true)
        .unwrap();
    assert_eq!(
        (accepted.order.oid, accepted.priority, accepted.order.cloid),
        (777, 1, order.client_id)
    );
    assert_eq!(ex.next_order_id, 778);
}

#[test]
fn spot_book_full_sale_uses_whole_lots_and_system_accounts_still_check_overflow() {
    use exchange::placement::PlacementRequest;
    let (mut ex, ctx, mut accounts) = state();
    ex.next_order_id = u64::MAX;
    ex.spot_orders.books.clear();
    let row = SpotOrder {
        asset: SpotAsset(0),
        lots: 1,
        price: 1,
        side: Side::Ask,
        order_type: PreparedType::Limit(2),
        reduce_only: false,
        client_id: None,
    };
    let mut submit = |user, order: &SpotOrder, total| {
        accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(1)
            .or_default()
            .total = total;
        let req = PlacementRequest {
            index: 0,
            order,
            user,
            builder: None,
            bid: 0,
        };
        ex.allocate_spot_limit(&req, &accounts, ctx.now, false)
    };
    let minimum = Err(OrderError::MinimumNotional {
        external: 10_000,
        quote: Token(0),
        limit_bits: 10.0_f64.to_bits(),
    });
    assert_eq!(submit(ctx.user, &row, 2_000_000), minimum);
    assert_eq!(
        submit(ctx.user, &row, 1_999_999).unwrap().order.oid,
        u64::MAX
    );
    let bid = SpotOrder {
        side: Side::Bid,
        ..row
    };
    assert_eq!(submit(ctx.user, &bid, 0), minimum);
    for user in [[0xee; 20], [0xff; 20]] {
        assert!(submit(user, &bid, 0).is_ok());
        assert_eq!(
            submit(
                user,
                &SpotOrder {
                    lots: i64::MAX as u64,
                    ..bid
                },
                0
            ),
            minimum
        );
    }
    assert_eq!(ex.next_order_id, u64::MAX);
}

#[test]
fn spot_rest_checks_count_then_price_then_hold_and_cancellation_releases_it() {
    use exchange::{
        placement::PlacementRequest, spot_preprocess::SpotCancellation,
        spot_rest_risk::SpotMatchEntry,
    };
    let (mut ex, ctx, mut accounts) = state();
    let (asset, user) = (SpotAsset(0), ctx.user);
    ex.spot_orders.books.clear();
    ex.spot_orders.quote_halted.insert(Token(1), false);
    ex.next_order_id = 31;
    ex.open_orders.counts.insert(user, 1000);
    accounts.rewards.spot.user_states.entry(user).or_default();
    let order = SpotOrder {
        asset,
        side: Side::Bid,
        price: 1_200_100,
        lots: 1_000,
        order_type: PreparedType::Limit(2),
        client_id: None,
        reduce_only: false,
    };
    let req = PlacementRequest {
        order: &order,
        index: 0,
        user,
        builder: None,
        bid: 0,
    };
    let reject = |code| {
        Err(OrderError::Market {
            external: 10_000,
            reason: (1_u64 << 63) | code,
        })
    };
    assert_eq!(
        ex.enter_spot_limit(&req, &mut accounts, ctx.now, false),
        reject(24)
    );
    ex.open_orders.counts.insert(user, 999);
    assert_eq!(
        ex.enter_spot_limit(&req, &mut accounts, ctx.now, false),
        reject(19)
    );
    assert!(accounts.rewards.spot.user_states[&user].is_empty());
    let accepted = SpotOrder {
        price: 1_200_000,
        ..order
    };
    let req = PlacementRequest {
        order: &accepted,
        ..req
    };
    assert_eq!(
        ex.enter_spot_limit(&req, &mut accounts, ctx.now, false),
        reject(18)
    );
    let balance = accounts
        .rewards
        .spot
        .user_states
        .get_mut(&user)
        .unwrap()
        .get_mut(&0)
        .unwrap();
    assert_eq!((balance.total, balance.hold), (0, 0));
    balance.total = 1_200_000_009;
    balance.hold = 9;
    let SpotMatchEntry::Reserved {
        pending,
        token,
        amount,
    } = ex
        .enter_spot_limit(&req, &mut accounts, ctx.now, false)
        .unwrap()
    else {
        panic!("empty book")
    };
    assert_eq!(
        (token, amount.0, pending.order.oid),
        (Token(0), 1_200_000_000, 34)
    );
    assert_eq!(
        accounts.rewards.spot.user_states[&user][&0].hold,
        1_200_000_009
    );
    assert_eq!(ex.open_orders.counts[&user], 999);
    let record = ex
        .append_spot_rest(&pending, pending.order.sz, &mut NoopOverflowSink)
        .unwrap();
    assert_eq!(record.route.record_width(), 712);
    assert_eq!(ex.open_orders.counts[&user], 1000);
    assert_eq!(
        accounts.rewards.spot.user_states[&user][&0].hold,
        1_200_000_009
    );
    ex.cancel_spot_order(
        &mut accounts,
        SpotCancellation {
            asset,
            user,
            oid: 34,
            code: 0,
        },
        ctx.now,
        &mut NoopOverflowSink,
    )
    .unwrap();
    assert_eq!(accounts.rewards.spot.user_states[&user][&0].hold, 9);
    assert_eq!(ex.open_orders.counts[&user], 999);
}

#[test]
fn spot_rest_cap_is_skipped_when_crossing_and_band_uses_the_maker_price() {
    use exchange::{placement::PlacementRequest, spot_rest_risk::SpotMatchEntry};
    let (mut ex, ctx, mut accounts) = state();
    ex.spot_orders.books.clear();
    ex.spot_orders.quote_halted.insert(Token(1), true);
    ex.open_orders.counts.insert(ctx.user, u64::MAX);
    let row = SpotOrder {
        asset: SpotAsset(0),
        side: Side::Ask,
        price: 700_000,
        lots: 10,
        order_type: PreparedType::Limit(1),
        client_id: None,
        reduce_only: false,
    };
    let req = PlacementRequest {
        order: &row,
        index: 0,
        user: ctx.user,
        builder: None,
        bid: 0,
    };
    insert(&mut ex, 4, Side::Bid, 799_990);
    assert_eq!(
        ex.enter_spot_limit(&req, &mut accounts, ctx.now, false),
        Err(OrderError::Market {
            external: 10_000,
            reason: (1_u64 << 63) | 19
        })
    );
    insert(&mut ex, 5, Side::Bid, 800_000);
    let SpotMatchEntry::Crossing { pending, price } = ex
        .enter_spot_limit(&req, &mut accounts, ctx.now, false)
        .unwrap()
    else {
        panic!("expected maker")
    };
    assert_eq!((price, pending.order.limit_px), (Px(800_000), Px(700_000)));
    assert!(!accounts.rewards.spot.user_states.contains_key(&ctx.user));
}

#[test]
fn spot_status_distinguishes_two_rejection_ids_and_a_resting_reply() {
    use exchange::{
        placement::PlacementRequest,
        spot_placement_events::{SpotBookEvent::*, SpotLimitProgress},
        spot_status::SpotOrderKind,
    };
    let (mut ex, ctx, mut accounts) = state();
    let (asset, user) = (SpotAsset(0), ctx.user);
    ex.spot_orders.books.clear();
    let order = SpotOrder {
        asset,
        lots: 20_000,
        price: 50_000,
        side: Side::Bid,
        order_type: PreparedType::Limit(2),
        client_id: Some([5; 16]),
        reduce_only: false,
    };
    let req = PlacementRequest {
        order: &order,
        index: 0,
        user,
        builder: None,
        bid: 0,
    };
    ex.next_order_id = 777;
    accounts
        .rewards
        .spot
        .user_states
        .entry(user)
        .or_default()
        .entry(0)
        .or_default()
        .total = 1_000_000_000;
    let mut send = |ex: &mut Exchange| {
        let SpotLimitProgress::Finished { reply, events } = ex
            .start_spot_limit(&req, &mut accounts, ctx.now, false, &mut NoopOverflowSink)
            .unwrap()
        else {
            panic!("empty book")
        };
        (reply, events)
    };
    for (halt, reason, expected, code) in [(true, 23, 777, 35), (false, 24, 779, 36)] {
        ex.spot_orders.quote_halted.insert(Token(0), halt);
        ex.open_orders.counts.insert(user, 1000);
        let (reply, events) = send(&mut ex);
        assert_eq!(
            reply,
            Err(OrderError::Market {
                external: 10_000,
                reason: (1_u64 << 63) | reason
            })
        );
        let [Status(status), StatusEnd] = events.as_slice() else {
            panic!("unexpected status")
        };
        assert_eq!(
            (status.order.oid, status.code, status.time),
            (expected, code, ctx.now)
        );
        assert_eq!(ex.next_order_id, expected + 1);
    }
    ex.open_orders.counts.insert(user, 999);
    let (reply, events) = send(&mut ex);
    let placed = reply.unwrap();
    let [Level(record), Status(status), StatusEnd, EmptyCollection(pair)] = events.as_slice()
    else {
        panic!("resting events")
    };
    assert_eq!(
        (placed.oid, placed.client_id, placed.check_resting_priority),
        (780, order.client_id, true)
    );
    assert_eq!(
        (
            *pair,
            record.route.record_width(),
            status.code,
            status.order.kind
        ),
        (asset, 712, 0, SpotOrderKind::Limit)
    );
    assert_eq!(status.order.oid, placed.oid);
    assert_eq!(ex.next_order_id, 781);
    assert_eq!(ex.open_orders.counts[&user], 1000);
    assert_eq!(
        accounts.rewards.spot.user_states[&user][&0].hold,
        1_000_000_000
    );
}

#[test]
fn spot_match_clips_only_when_current_maker_exceeds_capacity() {
    use exchange::{
        perp_match_fees::MatchFees, perp_match_size::MakerStatus, spot_book_entry::SpotBookOrder,
    };
    let (mut ex, ctx, mut accounts) = state();
    insert(&mut ex, 11, Side::Ask, 50000);
    let asset = SpotAsset(0);
    let mut maker = ex
        .spot_orders
        .book_mut(asset)
        .get_order(11)
        .unwrap()
        .clone();
    maker.sz = Sz(6);
    maker.orig_sz = Sz(6);
    let mut pending = SpotBookOrder {
        asset,
        order: InsertOrderRequest {
            builder: None,
            oid: 12,
            user: ctx.user,
            side: Side::Bid,
            limit_px: Px(55000),
            sz: Sz(10),
            tif: Tif::Gtc,
            reduce_only: false,
            timestamp: 0,
            cloid: None,
        },
        priority: 0,
        market: false,
    };
    for (side, token, unit) in [(Side::Bid, 0, 50000), (Side::Ask, 1, 1000000)] {
        pending.order.side = side;
        pending.order.limit_px = if side == Side::Ask {
            Px(49000)
        } else {
            Px(55000)
        };
        maker.side = side.opposite();
        for (total, hold, fill, left) in
            [(6 * unit + 1, 1, 6, 10), (6 * unit, 1, 5, 5), (1, 2, 0, 0)]
        {
            let b = accounts
                .rewards
                .spot
                .user_states
                .entry(ctx.user)
                .or_default()
                .entry(token)
                .or_default();
            b.total = total;
            b.hold = hold;
            let fees = MatchFees {
                accounts: &accounts,
                mode: 4,
                maker: None,
                taker: None,
            };
            let mut calls = Vec::new();
            let size = ex
                .size_spot_match(&pending, &maker, 10, fees, |q| {
                    assert_eq!((q.mode, q.amount), (4, 1_000_000_000));
                    calls.push((q.user, q.side, q.taker));
                    Ok(())
                })
                .unwrap();
            assert_eq!(
                calls,
                [(maker.user, maker.side, false), (ctx.user, side, true)]
            );
            assert_eq!(size.maker, MakerStatus::Unchanged);
            assert_eq!((size.fill_lots, size.taker_lots), (fill, left));
            assert_eq!(
                size.taker_error,
                (fill < 6).then_some(OrderError::Market {
                    external: 10000,
                    reason: (1 << 63) | 18,
                })
            );
        }
    }
    let fees = MatchFees {
        accounts: &accounts,
        mode: 0,
        maker: None,
        taker: None,
    };
    maker.reduce_only = true;
    let privileged = exchange::fees::PRIVILEGED_OPEN_ORDER_ADDRESSES;
    for (who, other, lots, status) in [
        (ctx.user, ctx.user, 0, MakerStatus::Unchanged),
        (ctx.user, ctx.user, 1, MakerStatus::SelfTrade),
        (privileged[0], privileged[1], 1, MakerStatus::SelfTrade),
        (ctx.user, privileged[1], 1, MakerStatus::ReduceOnly),
    ] {
        pending.order.user = who;
        maker.user = other;
        let size = ex
            .size_spot_match(&pending, &maker, lots, fees, |_| unreachable!())
            .unwrap();
        assert_eq!(
            (size.maker, size.fill_lots, size.taker_lots),
            (status, 0, lots)
        );
    }
    maker.side = pending.order.side;
    assert_eq!(
        ex.size_spot_match(&pending, &maker, 1, fees, |_| unreachable!()),
        Err(OrderError::InvalidLayout)
    );
}

#[test]
fn spot_fees_distinguish_bid_trial_from_ask_builder_and_referral() {
    use exchange::{
        action_dispatch::{fees::SpotFeeScale, set_referrer::User, sub_accounts::AccountSettings},
        spot_match_size::SpotFeeRequest,
    };
    let (mut ex, ctx, mut accounts) = state();
    let asset = SpotAsset(0);
    let builder = Builder {
        builder: [8; 20],
        fee: 10,
        shares: vec![],
    };
    let mut request = SpotFeeRequest {
        builder: Some(&builder),
        asset,
        amount: 10_000_000,
        user: ctx.user,
        mode: 0,
        taker: true,
        side: Side::Bid,
    };
    accounts.fees.referral_discount = 0.125;
    accounts.fees.discounts = vec![[0.5, 0.125], [1., 0.25]];
    accounts.referred.insert(
        ctx.user,
        User {
            referrer: Some([7; 20]),
        },
    );
    for user in [[7; 20], [8; 20]] {
        accounts.sub_accounts.settings.insert(
            user,
            AccountSettings {
                rates: [0., 0., 0., 0., 1.],
                factor: 1.,
                extra: None,
            },
        );
    }
    let mut original = [0.; 8];
    original[6] = 0.0005;
    accounts.sub_accounts.settings.insert(
        ctx.user,
        AccountSettings {
            rates: [0., 0., 0.00045, 0.0001, 0.5],
            factor: 1.,
            extra: Some((std::num::NonZeroU32::MIN, original)),
        },
    );
    let bid = ex.spot_fee_quote(request, &accounts).unwrap();
    assert_eq!(
        (bid.fees.debit, bid.fees.trial, bid.fees.distribution),
        (4375, 0, [0, 4375])
    );
    assert_eq!((bid.builder_amount, bid.fees.referral), (None, None));
    request.side = Side::Ask;
    let ask = ex.spot_fee_quote(request, &accounts).unwrap();
    assert_eq!(
        (ask.fees.debit, ask.fees.trial, ask.fees.distribution),
        (5374, 437, [0, 3445])
    );
    assert_eq!((ask.builder_amount, ask.fees.referral), (Some(1492), None));
    request.builder = None;
    let plain = ex.spot_fee_quote(request, &accounts).unwrap();
    assert_eq!(
        (plain.fees.debit, plain.fees.referral),
        (4374, Some(([7; 20], 492)))
    );
    ex.spot_orders.token_outcomes.insert(Token(1), 41);
    accounts.outcomes.outcomes.insert(41, Default::default());
    assert_eq!(
        ex.spot_fee_quote(request, &accounts),
        Err(OrderError::InvalidLayout)
    );
    ex.spot_orders.outcome_fee_multiplier = Some(1.5);
    ex.spot_orders.outcome_fee_shares.insert(41, 0.375);
    let outcome = ex.spot_fee_quote(request, &accounts).unwrap();
    assert_eq!(
        (
            outcome.fees.debit,
            outcome.fees.trial,
            outcome.fees.distribution
        ),
        (9023, 902, [1937, 5169])
    );
    ex.spot_orders.quote_halted.insert(Token(1), true);
    assert_eq!(
        ex.spot_fee_scale(asset, &accounts),
        Ok(SpotFeeScale::Reduced)
    );
    assert_eq!(
        ex.spot_fee_quote(request, &accounts).unwrap().fees.debit,
        874
    );
    request.amount = 1 << 63;
    assert_eq!(
        ex.spot_fee_quote(request, &accounts),
        Err(OrderError::InvalidLayout)
    );
}

#[test]
fn spot_settlement_checks_both_totals_and_preserves_existing_entries() {
    use exchange::{
        assets::{OverflowKind, RecordingOverflowSink},
        spot_settlement::SpotTrade,
    };
    let (mut ex, ctx, mut accounts) = state();
    ex.spot_meta.tokens[1].wei_decimals = 5;
    ex.spot_orders
        .deployer_shares
        .insert(Token(1), ([3; 20], 50000));
    ex.spot_orders
        .deployer_shares
        .insert(Token(0), ([4; 20], 50000));
    accounts.sub_accounts.default_rates = [0., 0., 0.00045, 0.0001];
    let (buyer, seller) = (ctx.user, [2; 20]);
    let asset = SpotAsset(0);
    let trade = SpotTrade {
        asset,
        price: 50000,
        lots: 10,
        taker_side: Side::Bid,
        sides: [(buyer, None), (seller, None)],
    };
    let mut sink = RecordingOverflowSink::default();
    for (user, key, total) in [(buyer, 0, 500001), (seller, 1, 9999)] {
        let row = accounts.rewards.spot.user_states.entry(user).or_default();
        let b = row.entry(key).or_default();
        b.total = total;
        b.hold = total;
        b.entry_ntl = 13;
    }
    let before = accounts.rewards.spot.user_states.clone();
    assert_eq!(
        ex.settle_spot_fill(&mut accounts, trade, 1, &mut sink),
        Ok(None)
    );
    assert_eq!(before, accounts.rewards.spot.user_states);
    assert!(accounts.rewards.spot.token_fees_collected.is_empty());
    assert!(accounts.rewards.credited_tokens.is_empty());
    accounts
        .rewards
        .spot
        .user_states
        .get_mut(&seller)
        .unwrap()
        .get_mut(&1)
        .unwrap()
        .total = 10002;
    let result = ex
        .settle_spot_fill(&mut accounts, trade, 1, &mut sink)
        .unwrap()
        .unwrap();
    assert_eq!(result.charges.map(|c| c.fees.debit), [225, 50]);
    assert_eq!(result.fee_deficits, [false, false]);
    let state = &accounts.rewards.spot;
    let rows = &state.user_states;
    assert_eq!(
        (
            rows[&buyer][&0].total,
            rows[&buyer][&0].hold,
            rows[&buyer][&0].entry_ntl
        ),
        (1, 1, 13)
    );
    assert_eq!((rows[&seller][&1].total, rows[&seller][&1].hold), (2, 0));
    assert_eq!(
        (rows[&buyer][&1].total, rows[&seller][&0].total),
        (9996, 499950)
    );
    assert_eq!((rows[&[3; 20]][&1].total, rows[&[4; 20]][&0].total), (2, 0));
    assert_eq!(state.token_fees_collected, [(0, 50), (1, 2)].into());
    assert_eq!(sink.events, [OverflowKind::UnsignedSub]);
}

#[test]
fn spot_settlement_converts_the_ask_rebate_to_base_and_reports_a_pool_deficit() {
    use exchange::{
        assets::{OverflowKind, RecordingOverflowSink},
        spot_settlement::SpotTrade,
    };
    let (mut ex, ctx, mut accounts) = state();
    ex.spot_meta.tokens[1].wei_decimals = 5;
    accounts.sub_accounts.default_rates = [0., 0., 0.00045, -0.001];
    let (buyer, seller) = (ctx.user, [2; 20]);
    let trade = SpotTrade {
        asset: SpotAsset(0),
        price: 50000,
        lots: 10,
        taker_side: Side::Bid,
        sides: [(buyer, None), (seller, None)],
    };
    let mut sink = RecordingOverflowSink::default();
    for (user, key, total) in [(buyer, 0, 500000), (seller, 1, 10000)] {
        let row = accounts.rewards.spot.user_states.entry(user).or_default();
        let b = row.entry(key).or_default();
        b.total = total;
        b.hold = total;
    }
    accounts.rewards.spot.token_fees_collected.insert(1, 5);
    let result = ex
        .settle_spot_fill(&mut accounts, trade, 1, &mut sink)
        .unwrap()
        .unwrap();
    assert_eq!(result.charges[1].fees.rebate, 500);
    assert_eq!(result.fee_deficits, [true, false]);
    assert_eq!(accounts.rewards.spot.token_fees_collected[&1], 0);
    assert_eq!(accounts.rewards.spot.user_states[&seller][&1].total, 10);
    assert_eq!(accounts.rewards.credited_tokens[&seller], [0, 1].into());
    assert_eq!(sink.events, [OverflowKind::UnsignedSub]);
}

#[test]
fn spot_fill_snapshots_both_users_and_reserves_only_the_filled_amount() {
    use exchange::{perp_fill_size::MatchContext, spot_book_entry::SpotBookOrder};
    let (mut ex, ctx, mut accounts) = state();
    ex.spot_meta.tokens[1].wei_decimals = 5;
    accounts.sub_accounts.default_rates = [0., 0., 0.00045, 0.0001];
    let asset = SpotAsset(0);
    insert(&mut ex, 21, Side::Ask, 50000);
    let mut maker = ex
        .spot_orders
        .book_mut(asset)
        .get_order(21)
        .unwrap()
        .clone();
    maker.sz = Sz(10);
    maker.orig_sz = Sz(10);
    maker.cloid = Some([0x21; 16]);
    let pending = SpotBookOrder {
        asset,
        priority: 3_000_000,
        market: false,
        order: InsertOrderRequest {
            builder: None,
            user: ctx.user,
            oid: 22,
            cloid: Some([0x22; 16]),
            side: Side::Bid,
            sz: Sz(10),
            limit_px: Px(60000),
            timestamp: 0,
            tif: Tif::Gtc,
            reduce_only: false,
        },
    };
    for (user, token, total, hold) in [(ctx.user, 0, 300009, 9), (maker.user, 1, 10002, 10000)] {
        let b = accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(token)
            .or_default();
        b.total = total;
        b.hold = hold;
    }
    let context = MatchContext {
        accounts: &mut accounts,
        mode: 1,
        maker: None,
        taker: None,
        time: ctx.now,
    };
    let matched = ex
        .match_spot_maker(&pending, &maker, 10, context, &mut NoopOverflowSink)
        .unwrap();
    let fill = matched.fill.unwrap();
    assert_eq!(
        matched.size.taker_error,
        Some(OrderError::Market {
            external: 10000,
            reason: (1 << 63) | 18
        })
    );
    assert_eq!(
        (
            matched.size.taker_lots,
            fill.placement.lots,
            fill.placement.notional
        ),
        (6, 6, 300000)
    );
    assert_eq!((fill.time, fill.price), (ctx.now, 50000));
    assert_eq!(fill.sides[0].before, [0, 300009]);
    assert_eq!(fill.sides[1].before, [10002, 0]);
    assert_eq!(fill.sides.each_ref().map(|s| s.oid), [22, 21]);
    assert_eq!(
        fill.sides.each_ref().map(|s| s.client_id),
        [pending.order.cloid, maker.cloid]
    );
    assert_eq!(fill.placement.priority, [Some(9000), None]);
    assert_eq!(
        fill.settlement.unwrap().charges.map(|c| c.fees.debit),
        [135, 30]
    );
    let rows = &accounts.rewards.spot.user_states;
    assert_eq!(
        (rows[&ctx.user][&0].total, rows[&ctx.user][&0].hold),
        (9, 9)
    );
    assert_eq!(rows[&ctx.user][&1].total, 5998);
    assert_eq!(rows[&maker.user][&0].total, 299970);
    assert_eq!(rows[&maker.user][&1].hold, 4000);
}

#[test]
fn spot_fill_updates_slot_and_level_before_deferred_removal() {
    use exchange::{
        perp_fill_size::{MakerOutcome, MatchContext},
        spot_book_entry::SpotBookOrder,
        spot_fill_size::SpotMatchProgress,
    };
    let (mut ex, ctx, mut accounts) = state();
    let asset = SpotAsset(0);
    ex.spot_orders.books.clear();
    let mut pending = SpotBookOrder {
        asset,
        priority: 0,
        market: false,
        order: InsertOrderRequest {
            builder: None,
            user: ctx.user,
            oid: 22,
            cloid: None,
            side: Side::Bid,
            sz: Sz(5),
            limit_px: Px(60_000),
            timestamp: 0,
            tif: Tif::Gtc,
            reduce_only: false,
        },
    };
    let mut resting = pending.clone();
    resting.order.side = Side::Ask;
    resting.order.oid = 21;
    resting.order.limit_px = Px(50_000);
    let mut sink = NoopOverflowSink;
    ex.append_spot_rest(&resting, Sz(5), &mut sink).unwrap();
    resting.order.user = [17; 20];
    resting.order.oid = 17;
    ex.append_spot_rest(&resting, Sz(5), &mut sink).unwrap();
    for (user, token, amount, hold) in [
        (ctx.user, 0, 150_000, 0),
        ([17; 20], 1, 5_000_000, 5_000_000),
    ] {
        let row = accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(token)
            .or_default();
        row.total = amount;
        row.hold = hold;
    }
    let mut progress = SpotMatchProgress {
        remaining: Sz(5),
        ..Default::default()
    };
    for oid in [21, 17] {
        let step = ex
            .match_spot_slot(
                &pending,
                oid,
                &mut progress,
                MatchContext {
                    accounts: &mut accounts,
                    mode: 1,
                    maker: None,
                    taker: None,
                    time: ctx.now,
                },
                &mut sink,
            )
            .unwrap();
        if oid == 21 {
            assert!(step.fill.is_none());
            assert_eq!(progress.remaining, Sz(5));
            assert_eq!(
                progress.cancellations,
                [MakerOutcome {
                    oid,
                    user: ctx.user,
                    code: 9
                }]
            );
            assert_eq!(progress.removals[&ctx.user], [21]);
        } else {
            assert!(step.size.taker_error.is_some());
            assert_eq!(step.fill.unwrap().price, 50_000);
        }
    }
    assert!(progress.statuses.is_empty());
    assert_eq!((progress.traded, progress.remaining), (Sz(3), Sz(0)));
    assert_eq!(progress.changes.len(), 1);
    assert_eq!(progress.changes[0].route.record_width(), 712);
    let book = &ex.spot_orders.books[&asset];
    assert_eq!(book.total_sz(), Sz(7));
    assert_eq!(book.last_trade_px(), Some(Px(50_000)));
    assert_eq!(book.get_order(17).unwrap().sz, Sz(2));
    assert_eq!(book.best_order(Side::Ask).unwrap().oid, 21);

    pending.order.oid = 23;
    pending.order.sz = Sz(2);
    accounts
        .rewards
        .spot
        .user_states
        .get_mut(&ctx.user)
        .unwrap()
        .get_mut(&0)
        .unwrap()
        .total = 100_000;
    let mut next = SpotMatchProgress {
        remaining: Sz(2),
        ..Default::default()
    };
    ex.match_spot_slot(
        &pending,
        17,
        &mut next,
        MatchContext {
            accounts: &mut accounts,
            mode: 1,
            maker: None,
            taker: None,
            time: ctx.now,
        },
        &mut sink,
    )
    .unwrap();
    assert_eq!(
        next.statuses,
        [MakerOutcome {
            oid: 17,
            user: [17; 20],
            code: 0
        }]
    );
    assert!(next.removals.is_empty());
    let book = &ex.spot_orders.books[&asset];
    assert_eq!(book.total_sz(), Sz(5));
    assert_eq!(book.get_order(17).unwrap().sz, Sz(0));
    assert_eq!(book.total_open_orders(), 2);
}

#[test]
fn spot_sweep_crosses_fifo_until_the_next_price_gate_or_capacity() {
    use exchange::{perp_sweep::SweepContext, spot_book_entry::SpotBookOrder};
    for (restricted, funds, expected, rest) in [
        (true, 10_000_000, vec![30, 11], false),
        (false, 10_000_000, vec![30, 11, 8], true),
        (false, 2_000_000, vec![30, 11], false),
        (false, 0, vec![], false),
    ] {
        let (mut ex, ctx, mut accounts) = state();
        let asset = SpotAsset(0);
        ex.spot_orders.books.clear();
        if restricted {
            ex.spot_orders.quote_halted.insert(Token(1), false);
        }
        let pending = SpotBookOrder {
            asset,
            priority: 0,
            market: false,
            order: InsertOrderRequest {
                builder: None,
                user: ctx.user,
                oid: 77,
                side: Side::Bid,
                limit_px: Px(1_400_000),
                sz: Sz(4),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: None,
            },
        };
        let mut sink = NoopOverflowSink;
        for (oid, price) in [
            (30, 1_000_000),
            (11, 1_000_000),
            (8, 1_300_000),
            (3, 1_400_001),
        ] {
            let user = [oid as u8; 20];
            let maker = InsertOrderRequest {
                user,
                oid,
                side: Side::Ask,
                limit_px: Px(price),
                sz: Sz(1),
                ..pending.order.clone()
            };
            ex.spot_orders
                .book_mut(asset)
                .append_resting(&maker, Sz(1), None, &mut sink)
                .unwrap();
            let cell = accounts
                .rewards
                .spot
                .user_states
                .entry(user)
                .or_default()
                .entry(1)
                .or_default();
            cell.total = 1_000_000;
            cell.hold = cell.total;
        }
        accounts
            .rewards
            .spot
            .user_states
            .entry(ctx.user)
            .or_default()
            .entry(0)
            .or_default()
            .total = funds;
        let builders = Default::default();
        let result = ex.sweep_spot_levels(
            &pending,
            SweepContext {
                order: &ctx,
                accounts: &mut accounts,
                mode: 1,
                maker_builders: &builders,
                taker_builder: None,
            },
            &mut sink,
        );
        if funds == 0 {
            assert_eq!(
                result,
                Err(OrderError::Market {
                    external: 10000,
                    reason: (1 << 63) | 18
                })
            );
            continue;
        }
        let sweep = result.unwrap();
        assert_eq!(sweep.rest, rest);
        assert_eq!(
            sweep
                .fills
                .iter()
                .map(|f| f.sides[1].oid)
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            sweep.fills[1].sides[0].before,
            [1_000_000, funds - 1_000_000]
        );
        assert_eq!(
            sweep
                .progress
                .statuses
                .iter()
                .map(|v| (v.oid, v.code))
                .collect::<Vec<_>>(),
            expected.iter().map(|&oid| (oid, 0)).collect::<Vec<_>>()
        );
        assert_eq!(
            sweep.progress.remaining,
            Sz(if funds == 2_000_000 {
                0
            } else {
                4 - expected.len() as u64
            })
        );
        let book = &ex.spot_orders.books[&asset];
        assert_eq!(book.total_sz(), Sz(4 - expected.len() as u64));
        assert_eq!(book.total_open_orders(), 4);
        assert_eq!(book.get_order(3).unwrap().sz, Sz(1));
    }
}

#[test]
fn spot_maker_removal_protects_scheduled_peers_and_releases_only_removed_orders() {
    use exchange::{
        orderbook::{link_peers, OrderRelations},
        perp_fill_size::MakerOutcome,
        spot_fill_size::SpotMatchProgress,
    };
    let (mut ex, ctx, mut accounts) = state();
    let user = [32; 20];
    let asset = SpotAsset(0);
    ex.spot_orders.books.clear();
    ex.open_orders.counts.insert(user, 8);
    let balance = accounts
        .rewards
        .spot
        .user_states
        .entry(user)
        .or_default()
        .entry(1)
        .or_default();
    balance.hold = 7_000_000;
    balance.total = 7_000_000;
    let mut sink = NoopOverflowSink;
    let book = ex.spot_orders.book_mut(asset);
    for oid in 1..=8 {
        book.append_resting(
            &InsertOrderRequest {
                builder: None,
                oid,
                user,
                side: Side::Ask,
                limit_px: Px(10000),
                sz: Sz(1),
                tif: Tif::Gtc,
                timestamp: 1,
                reduce_only: false,
                cloid: None,
            },
            Sz(1),
            None,
            &mut sink,
        )
        .unwrap();
    }
    book.record_resting_fill(1, Sz(1), &mut sink).unwrap();
    link_peers(book, &user, 1, 2);
    link_peers(book, &user, 4, 5);
    for (parent, child) in [(1, 3), (2, 6), (7, 8)] {
        book.find_order_mut(&user, parent)
            .unwrap()
            .child_oids
            .push(child);
        book.find_order_mut(&user, child).unwrap().parent_oid = Some(parent);
    }
    let row = |oid, code| MakerOutcome { user, oid, code };
    let progress = SpotMatchProgress {
        statuses: vec![row(1, 0), row(4, 1), row(5, 2)],
        cancellations: vec![row(7, 9), row(6, 10)],
        ..Default::default()
    };
    let removed = ex
        .remove_spot_makers(asset, &progress, &mut accounts, ctx.now, &mut sink)
        .unwrap();
    assert_eq!(
        removed
            .iter()
            .map(|r| (r.order.oid, r.code))
            .collect::<Vec<_>>(),
        [(6, 11), (2, 11), (1, 1), (5, 5), (8, 9), (7, 9)]
    );
    let book = &ex.spot_orders.books[&asset];
    assert_eq!(book.get_order(3).unwrap().parent_oid, None);
    assert_eq!(book.get_order(4).unwrap().peer_oid, None);
    assert_eq!(book.total_sz(), Sz(2));
    assert_eq!(book.total_open_orders(), 2);
    assert_eq!(ex.open_orders.counts[&user], 2);
    let remaining = &accounts.rewards.spot.user_states[&user][&1];
    assert_eq!((remaining.total, remaining.hold), (7_000_000, 2_000_000));
}

#[test]
fn spot_remainder_rechecks_the_limit_after_removal_and_keeps_partial_fills() {
    use exchange::{
        placement::PlacementRequest,
        spot_remainder::{SpotDisposition, SpotExecutionContext},
    };
    for (funds, count, filled, rested) in [
        (1_600_000_000, 0, 20_000, true),
        (1_599_999_999, 0, 20_000, false),
        (2_000_000_000, 1000, 20_000, false),
        (500_000_000, 0, 10_000, false),
    ] {
        let (mut ex, mut ctx, mut accounts) = state();
        ex.spot_orders.books.clear();
        ex.next_order_id = 501;
        let maker = [16; 20];
        let taker = ctx.user;
        let asset = SpotAsset(0);
        ex.open_orders.counts.insert(taker, count);
        for (user, token, total) in [(maker, 1, 20_000_000_000), (taker, 0, funds)] {
            accounts
                .rewards
                .spot
                .user_states
                .entry(user)
                .or_default()
                .entry(token)
                .or_default()
                .total = total;
        }
        let mut order = SpotOrder {
            asset,
            lots: 20_000,
            price: 50_000,
            side: Side::Ask,
            order_type: PreparedType::Limit(2),
            client_id: Some([5; 16]),
            reduce_only: false,
        };
        let builders = Default::default();
        let run = |ex: &mut Exchange,
                   accounts: &mut AccountState,
                   ctx: &OrderContext,
                   order: &SpotOrder| {
            ex.execute_spot_limit(
                &PlacementRequest {
                    index: 0,
                    user: ctx.user,
                    order,
                    builder: None,
                    bid: 0,
                },
                ctx,
                SpotExecutionContext {
                    accounts,
                    mode: 1,
                    maker_builders: &builders,
                },
                false,
                &mut NoopOverflowSink,
            )
            .unwrap()
        };
        ctx.user = maker;
        assert!(matches!(
            run(&mut ex, &mut accounts, &ctx, &order).disposition,
            Ok(SpotDisposition::Resting(_))
        ));
        ctx.user = taker;
        order.lots = 30_000;
        order.price = 60_000;
        order.side = Side::Bid;
        let execution = run(&mut ex, &mut accounts, &ctx, &order);
        assert_eq!(execution.pending.order.oid, 502);
        assert_eq!(execution.sweep.fills.len(), 1);
        assert_eq!(execution.sweep.progress.traded, Sz(filled));
        let book = &ex.spot_orders.books[&asset];
        let balance = &accounts.rewards.spot.user_states[&taker][&0];
        assert_eq!(balance.total, funds - 50_000 * filled);
        let maker_hold = accounts.rewards.spot.user_states[&maker][&1].hold;
        if filled == 20_000 {
            assert_eq!(maker_hold, 0);
            assert_eq!(execution.removals.len(), 1);
            assert_eq!(execution.removals[0].code, 1);
            assert_eq!(ex.open_orders.counts[&maker], 0);
            assert!(book.get_order(501).is_none());
        } else {
            assert_eq!(execution.sweep.progress.remaining, Sz(0));
            assert_eq!(maker_hold, 10_000_000_000);
            assert!(execution.removals.is_empty());
            assert_eq!(book.get_order(501).unwrap().sz, Sz(10_000));
        }
        if rested {
            assert!(matches!(
                execution.disposition,
                Ok(SpotDisposition::Resting(_))
            ));
            assert_eq!(balance.hold, 600_000_000);
            let row = book.get_order(502).unwrap();
            assert_eq!((row.sz, row.orig_sz), (Sz(10_000), Sz(30_000)));
        } else {
            assert_eq!(
                execution.disposition,
                Ok(SpotDisposition::Closed {
                    unfilled: Sz(30_000 - filled)
                })
            );
            assert_eq!(balance.hold, 0);
            assert!(book.get_order(502).is_none());
        }
    }
}

#[test]
fn spot_fill_events_follow_book_updates_and_keep_the_original_status() {
    use exchange::{
        placement::PlacementRequest, spot_fill_events::SpotExecutionEvent::*,
        spot_placement_events::SpotBookEvent::*, spot_remainder::SpotExecutionContext,
    };
    let (mut ex, mut ctx, mut accounts) = state();
    ex.spot_orders.books.clear();
    ex.next_order_id = 501;
    let asset = SpotAsset(0);
    let taker = ctx.user;
    let builders = Default::default();
    let mut place = |user, side, lots, tif, funds| {
        let token = if side == Side::Bid { 0 } else { 1 };
        accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(token)
            .or_default()
            .total = funds;
        ctx.user = user;
        ex.place_spot_limit(
            &PlacementRequest {
                index: 0,
                user,
                builder: None,
                bid: 0,
                order: &SpotOrder {
                    asset,
                    lots,
                    price: 50_000,
                    side,
                    order_type: PreparedType::Limit(tif),
                    client_id: Some([user[0]; 16]),
                    reduce_only: false,
                },
            },
            &ctx,
            SpotExecutionContext {
                accounts: &mut accounts,
                mode: 1,
                maker_builders: &builders,
            },
            false,
            &mut NoopOverflowSink,
        )
        .unwrap()
    };
    for maker in [[15; 20], [16; 20]] {
        let result = place(maker, Side::Ask, 20_000, 2, 20_000_000_000);
        assert!(matches!(
            result.events.as_slice(),
            [
                Book(Level(_)),
                Book(Status(_)),
                Book(StatusEnd),
                Collection { .. }
            ]
        ));
    }
    let mut result = place(taker, Side::Bid, 50_000, 1, 3_000_000_000);
    let reply = result.reply.as_ref().unwrap();
    assert_eq!(
        (reply.oid, reply.check_resting_priority, reply.fills.len()),
        (503, false, 2)
    );
    let [Book(Level(_)), Book(Level(_)), Book(Level(_)), Book(Status(a)), Book(Level(_)), Book(Status(b)), Book(Status(close)), Trade {
        fill: 0,
        flags: [false, true],
    }, Participant {
        fill: 0,
        side: Side::Bid,
        price: 50_000,
    }, Participant {
        fill: 0,
        side: Side::Ask,
        price: 50_000,
    }, Trade {
        fill: 1,
        flags: [false, true],
    }, Participant {
        fill: 1,
        side: Side::Bid,
        price: 50_000,
    }, Participant {
        fill: 1,
        side: Side::Ask,
        price: 50_000,
    }, Book(Status(original)), Book(StatusEnd), Collection {
        asset: id,
        removals,
    }] = result.events.as_slice()
    else {
        panic!("{:?}", result.events)
    };
    assert_eq!((a.order.oid, b.order.oid, close.order.oid), (501, 502, 503));
    assert_eq!((a.code, b.code, close.code, original.code), (1, 1, 1, 0));
    assert_eq!(
        (close.order.remaining, original.order.remaining),
        (100., 500.)
    );
    assert_eq!(original.order.oid, reply.oid);
    assert_eq!(*id, asset);
    assert!(removals.is_empty());
    for (i, fill) in result.fills.iter().enumerate() {
        assert_eq!(fill.placement, reply.fills[i]);
        assert_eq!(
            (fill.sides[0].oid, fill.sides[1].oid),
            (503, 501 + i as u64)
        );
    }

    let reject = place([18; 20], Side::Bid, 20_000, 2, 0);
    assert!(matches!(reject.reply,Err(OrderError::Market{reason,..}) if reason==(1<<63)|18));
    assert!(
        matches!(reject.events.as_slice(),[Book(Status(s)),Book(StatusEnd)]
        if s.order.oid==505 && s.code==30)
    );
    assert_eq!(ex.next_order_id, 506);

    use exchange::spot_consumer::SpotConsumerStep::{FeeCredit, Outcome, Release};
    let mut credits = Vec::new();
    let mut captures = Vec::new();
    let mut released = 0;
    ex.consume_spot_events(&mut accounts, &mut result, 1, |_, _, step| {
        match step {
            Outcome { .. } => panic!("ordinary pair"),
            FeeCredit { fill, side } => credits.push(fill.sides[side.as_u8() as usize].oid),
            Release { event, prior_base } => {
                released += 1;
                if let Participant { side, .. } = event {
                    captures.push((*side, prior_base.unwrap()));
                } else {
                    assert!(prior_base.is_none());
                }
            }
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(credits, [503, 501, 503, 502]);
    assert_eq!(
        captures,
        [
            (Side::Bid, 0),
            (Side::Ask, 0),
            (Side::Bid, 1_000_000_000),
            (Side::Ask, 0)
        ]
    );
    assert_eq!(released, 16);
    assert_eq!(
        accounts.rewards.spot.user_states[&taker][&1].entry_ntl,
        2_000_000_000
    );
    assert_eq!(result.reply.as_ref().unwrap().fills.len(), 2);
    assert!(result.events.is_empty());
    ex.consume_spot_events(&mut accounts, &mut result, 1, |_, _, _| {
        panic!("duplicate event")
    })
    .unwrap();
}

#[test]
fn spot_book_replies_apply_maker_cancellation_before_the_late_rejection() {
    use exchange::{
        action_dispatch::{aliases::Overrides, outcome::Outcome, selection::Admission},
        placement::PlacementRequest,
        spot_book_replies::{SpotBookContext, SpotBookReason},
        spot_fill_events::SpotExecutionEvent::Book,
        spot_placement_events::SpotBookEvent::{Level, Status, StatusEnd},
        spot_pretrade::SpotPretrade,
    };
    let (mut ex, ctx, mut accounts) = state();
    ex.spot_orders.books.clear();
    ex.next_order_id = 501;
    let user = ctx.user;
    let asset = SpotAsset(0);
    accounts
        .rewards
        .spot
        .user_states
        .entry(user)
        .or_default()
        .entry(1)
        .or_default()
        .total = 20_000_000_000;
    let mut gate = Admission {
        overrides: Overrides::Tree(&Default::default()),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        restricted: &Default::default(),
        selector: &Default::default(),
        state: &mut Default::default(),
        accounts: &mut accounts,
    };
    let builder = Builder {
        builder: [8; 20],
        fee: 10,
        shares: vec![],
    };
    let mut builders = std::collections::BTreeMap::new();
    for (side, tif) in [(Side::Ask, 2), (Side::Bid, 1)] {
        let order = SpotOrder {
            asset,
            price: 50_000,
            lots: 20_000,
            side,
            order_type: PreparedType::Limit(tif),
            client_id: None,
            reduce_only: false,
        };
        let mut consumed = 0;
        let result=ex.execute_spot_book(
            &PlacementRequest{index:0,user,order:&order,builder:Some(&builder),bid:0},&mut gate,
            SpotBookContext{order:&ctx,mode:1,flag:true,priority_alo:false,maker_builders:&mut builders},
            &mut NoopOverflowSink,
            |ex,gate,result|{
                consumed+=1;
                if side==Side::Ask{return;}
                assert!(matches!(result.events.as_slice(),
                    [Book(Level(_)),Book(Status(cancel)),Book(Status(reject)),Book(StatusEnd)]
                    if (cancel.order.oid,cancel.code,reject.order.oid,reject.code)==(501,9,503,23)));
                assert_eq!(ex.open_orders.counts[&user],0);
                assert_eq!(gate.accounts.rewards.spot.user_states[&user][&1].hold,0);
                // Make a premature external-ID lookup observable.
                ex.spot_orders.token_outcomes.insert(Token(1),41);
                gate.accounts.outcomes.outcomes.insert(41,Outcome{tokens:[3,1],..Default::default()});
            },|_,_,_|panic!("ordinary pair"));
        assert_eq!(consumed, 1);
        if side == Side::Ask {
            assert!(matches!(result,Ok(SpotPretrade::Executed(p)) if p.oid==501));
            assert_eq!(builders.get(&501), Some(&builder));
        } else {
            assert!(builders.is_empty());
            let error = result.unwrap_err();
            assert_eq!(error.status(), Some(0x188));
            assert_eq!(
                error,
                OrderError::SpotBook {
                    external: 100_000_411,
                    flag: true,
                    reason: SpotBookReason::Market((1 << 63) | 8)
                }
            );
        }
    }
    assert_eq!(ex.next_order_id, 504);
}

#[test]
fn spot_cost_basis_uses_captured_totals_and_updates_only_the_selected_side() {
    use exchange::{
        placement::PlacementFill,
        spot_fill::{SpotFill, SpotFillParticipant},
    };
    let (mut ex, ctx, mut accounts) = state();
    ex.spot_meta.tokens[1].wei_decimals = 5;
    ex.spot_meta.universe[0].quote = Token(2);
    ex.token_prices.insert(Token(2), 750);
    let fill = SpotFill {
        placement: PlacementFill {
            asset: SpotAsset(0),
            lots: 10,
            notional: 500_000,
            priority: [None; 2],
            second_side: false,
        },
        price: 50_000,
        time: ctx.now,
        sides: std::array::from_fn(|i| SpotFillParticipant {
            user: [1 + i as u8; 20],
            oid: 7 + i as u64,
            client_id: None,
            builder: None,
            before: [25_001, 1_000_010],
        }),
        settlement: None,
    };
    for person in &fill.sides {
        let row = accounts
            .rewards
            .spot
            .user_states
            .entry(person.user)
            .or_default();
        for (token, basis) in [(1, 900_000), (2, 200_000)] {
            let cell = row.entry(token).or_default();
            cell.total = 699 + token as u64;
            cell.hold = 99 + token as u64;
            cell.entry_ntl = basis;
        }
    }
    let values = |s: &AccountState, side: Side| {
        let row = &s.rewards.spot.user_states[&fill.sides[side.as_u8() as usize].user];
        [1, 2].map(|t| {
            let balance = &row[&t];
            assert_eq!(
                (balance.total, balance.hold),
                (699 + t as u64, 99 + t as u64)
            );
            balance.entry_ntl
        })
    };
    assert_eq!(
        ex.update_spot_cost_basis(&mut accounts, &fill, Side::Bid),
        Ok(900_000)
    );
    assert_eq!(values(&accounts, Side::Bid), [4_650_000, 100_000]);
    assert_eq!(values(&accounts, Side::Ask), [900_000, 200_000]);
    assert_eq!(
        ex.update_spot_cost_basis(&mut accounts, &fill, Side::Ask),
        Ok(900_000)
    );
    assert_eq!(values(&accounts, Side::Ask), [540_014, 3_950_000]);

    let guard = u64::MAX / 100;
    let user = fill.sides[1].user;
    for (old, expected) in [(guard, guard), (guard - 1, 0)] {
        accounts
            .rewards
            .spot
            .user_states
            .get_mut(&user)
            .unwrap()
            .get_mut(&1)
            .unwrap()
            .entry_ntl = old;
        let mut depleted = fill.clone();
        depleted.sides[1].before[0] = 123;
        assert_eq!(
            ex.update_spot_cost_basis(&mut accounts, &depleted, Side::Ask),
            Ok(old)
        );
        assert_eq!(values(&accounts, Side::Ask)[0], expected);
    }
}

#[test]
fn spot_credit_advances_the_cap_and_pays_the_resting_builder_before_the_next_order() {
    use exchange::{
        action_dispatch::{aliases::Overrides, selection::Admission},
        action_wire::user::orders::BuilderShare,
        placement::PlacementRequest,
        spot_book_replies::SpotBookContext,
        spot_pretrade::SpotPretrade,
    };
    let (mut ex, mut ctx, mut accounts) = state();
    ex.spot_orders.books.clear();
    ex.next_order_id = 501;
    let buyer = ctx.user;
    let seller = [2; 20];
    let day = ctx.now.words()[0];
    let builder = Builder {
        builder: [8; 20],
        fee: 10,
        shares: vec![BuilderShare {
            builder: [9; 20],
            share: 25_000,
        }],
    };
    let mut builders = Default::default();
    for (user, token, total) in [(buyer, 0, 3_000_000_000), (seller, 1, 20_000_000_000)] {
        accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(token)
            .or_default()
            .total = total;
    }
    let mut gate = Admission {
        overrides: Overrides::Tree(&Default::default()),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        restricted: &Default::default(),
        selector: &Default::default(),
        state: &mut Default::default(),
        accounts: &mut accounts,
    };
    ex.open_orders.counts.insert(buyer, 1_000);
    ex.open_orders.volumes.spot.entry(buyer).or_default().scaled = 499_999_000;
    gate.accounts
        .referrals
        .volume_rows
        .entry(buyer)
        .or_default()
        .insert(0, 12);
    for (index, (user, side, tif)) in [
        (seller, Side::Ask, 2),
        (buyer, Side::Bid, 1),
        (buyer, Side::Bid, 2),
    ]
    .into_iter()
    .enumerate()
    {
        ctx.user = user;
        let order = SpotOrder {
            asset: SpotAsset(0),
            price: 50_000,
            lots: 20_000,
            side,
            order_type: PreparedType::Limit(tif),
            client_id: None,
            reduce_only: false,
        };
        let result = ex
            .execute_spot_book(
                &PlacementRequest {
                    user,
                    index,
                    order: &order,
                    builder: (index == 0).then_some(&builder),
                    bid: 0,
                },
                &mut gate,
                SpotBookContext {
                    order: &ctx,
                    mode: 1,
                    flag: false,
                    priority_alo: false,
                    maker_builders: &mut builders,
                },
                &mut NoopOverflowSink,
                |ex, gate, record| {
                    if index == 1 {
                        assert_eq!(record.fills.len(), 1);
                        assert_eq!(ex.open_orders.volumes.spot[&buyer].scaled, 500_000_000);
                        assert_eq!(ex.spot_orders.volumes.daily[&(buyer, day)], [0, 1_000]);
                        assert_eq!(ex.spot_orders.volumes.daily[&(seller, day)], [1_000, 0]);
                        assert_eq!(ex.spot_orders.volumes.totals[&day].raw, 1_000);
                        assert_eq!(gate.accounts.referrals.volume_rows[&buyer][&0], 1_012);
                        assert_eq!(ex.fee_ledger.primary_cells[&(buyer, 0)].extra_credit, 1_012);
                        assert_eq!(ex.fee_ledger.secondary_credits[&([9; 20], 0)], 25_000);
                        assert_eq!(ex.fee_ledger.secondary_credits[&([8; 20], 0)], 75_000);
                        assert_eq!(
                            gate.accounts.rewards.spot.user_states[&buyer][&1].entry_ntl,
                            1_000_000_000
                        );
                    }
                },
                |_, _, _| panic!("ordinary pair"),
            )
            .unwrap();
        assert!(
            matches!(result,SpotPretrade::Executed(p) if p.oid==501+index as u64 && p.check_resting_priority==(index!=1))
        );
    }
    assert_eq!(ex.open_orders.counts[&buyer], 1_001);
    assert_eq!(ex.spot_orders.volumes.totals[&day].scaled, 1_000);
    assert!(builders.is_empty());
}

fn outcome_fill() -> (Exchange, AccountState, exchange::spot_fill::SpotFill) {
    use exchange::{
        action_dispatch::outcome::{Outcome, Owner},
        placement::PlacementFill,
        spot_fill::{SpotFill, SpotFillParticipant},
    };
    let (mut ex, ctx, mut accounts) = state();
    let users = [[1; 20], [2; 20]];
    let owner = [3; 20];
    let builder = [8; 20];
    let price = 50_000;
    ex.spot_orders.token_outcomes.insert(Token(1), 41);
    ex.spot_orders.outcome_fee_multiplier = Some(1.5);
    ex.spot_orders.outcome_fee_shares.insert(41, 0.25);
    accounts.outcomes.outcomes.insert(
        41,
        Outcome {
            owner: Owner::Deployed(owner),
            tokens: [1, 2],
            ..Default::default()
        },
    );
    accounts.sub_accounts.default_rates = [0., 0., 0.0004, 0.0001];
    for user in users {
        let cell = accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(0)
            .or_default();
        cell.total = 80_000;
        cell.hold = 79_999;
    }
    let fill = SpotFill {
        placement: PlacementFill {
            asset: SpotAsset(0),
            lots: 200,
            notional: 10_000_000,
            priority: [None; 2],
            second_side: true,
        },
        price,
        time: ctx.now,
        sides: std::array::from_fn(|i| SpotFillParticipant {
            user: users[i],
            oid: 10 + i as u64,
            builder: Some(Builder {
                builder,
                fee: 10,
                shares: vec![],
            }),
            client_id: None,
            before: [0, 80_000],
        }),
        settlement: None,
    };
    (ex, accounts, fill)
}

#[test]
fn spot_outcome_payment_distinguishes_skipped_capped_and_full_debits() {
    for (side, available, expected, debit) in [
        (Side::Ask, 0, 0, 8_500),
        (Side::Ask, 1, 1, 8_500),
        (Side::Ask, 8_500, 8_500, 8_500),
        (Side::Bid, 0, 0, 0),
        (Side::Bid, 1, 1, 1),
        (Side::Bid, 1_001, 1_000, 1_000),
    ] {
        let (ex, mut accounts, fill) = outcome_fill();
        let user = fill.sides[side.as_u8() as usize].user;
        let hold = 80_000 - available;
        let balances = accounts.rewards.spot.user_states.get_mut(&user).unwrap();
        balances.get_mut(&0).unwrap().hold = hold;
        let row = ex
            .charge_spot_outcome(&mut accounts, &fill, side, 1, &mut NoopOverflowSink)
            .unwrap();
        assert_eq!(row.quote_paid, Some(expected));
        assert_eq!(row.charge.unwrap().fees.debit, debit);
        let cell = &accounts.rewards.spot.user_states[&user][&0];
        assert_eq!((cell.total, cell.hold), (80_000 - expected, hold));
    }

    for (side, price, has_builder, expected) in [
        (Side::Bid, 50_000, false, None),
        (Side::Ask, 0, true, None),
        (Side::Bid, 0, true, Some(1)),
    ] {
        let (ex, mut accounts, mut fill) = outcome_fill();
        if !has_builder {
            fill.sides[0].builder = None;
        }
        fill.price = price;
        let row = ex
            .charge_spot_outcome(&mut accounts, &fill, side, 1, &mut NoopOverflowSink)
            .unwrap();
        assert_eq!(row.quote_paid, expected);
    }
}

#[test]
fn spot_outcome_payment_precedes_credit_to_the_same_owner() {
    let (ex, mut accounts, mut fill) = outcome_fill();
    let owner = [3; 20];
    let ask = &mut fill.sides[1];
    let balances = accounts.rewards.spot.user_states.remove(&ask.user).unwrap();
    accounts.rewards.spot.user_states.insert(owner, balances);
    ask.user = owner;

    let row = ex
        .charge_spot_outcome(&mut accounts, &fill, Side::Ask, 1, &mut NoopOverflowSink)
        .unwrap();
    assert_eq!(row.quote_paid, Some(1));
    let cell = &accounts.rewards.spot.user_states[&owner][&0];
    assert_eq!((cell.total, cell.hold), (80_000, 79_999));
}

#[test]
fn spot_outcome_fees_use_the_participant_copy_and_pay_from_available_quote() {
    use exchange::{
        placement::Placement,
        spot_fill_events::{SpotExecutionEvent::Participant, SpotPlacement},
    };
    let (mut ex, mut accounts, fill) = outcome_fill();
    let users = fill.sides.each_ref().map(|p| p.user);
    let owner = [3; 20];
    let builder = [8; 20];
    let price = fill.price;
    let day = fill.time.words()[0];
    let mut placement = SpotPlacement {
        reply: Ok(Placement {
            oid: 11,
            client_id: None,
            fills: vec![fill.placement],
            check_resting_priority: false,
        }),
        fills: vec![fill.clone()],
        events: [Side::Bid, Side::Ask]
            .into_iter()
            .map(|side| Participant {
                fill: 0,
                side,
                price,
            })
            .collect(),
    };
    let released = ex
        .settle_spot_events(&mut accounts, &mut placement, 1, &mut NoopOverflowSink)
        .unwrap();
    assert_eq!(released.len(), 2);
    assert!(placement.events.is_empty());
    assert_eq!(placement.fills, [fill]);
    for user in users {
        let cell = &accounts.rewards.spot.user_states[&user][&0];
        assert_eq!((cell.total, cell.hold), (79_999, 79_999));
        assert_eq!(ex.open_orders.volumes.spot[&user].scaled, 15);
    }
    assert_eq!(accounts.rewards.spot.user_states[&owner][&0].total, 1);
    assert_eq!(accounts.rewards.spot.token_fees_collected[&0], 7_499);
    assert_eq!(ex.fee_ledger.secondary_credits[&(builder, 0)], 1_001);
    assert_eq!(ex.spot_orders.volumes.totals[&day].raw, 10);
    assert_eq!(
        accounts.rewards.spot.user_states[&users[0]][&1].entry_ntl,
        10_000_000
    );
}

#[test]
fn spot_indexed_second_side_reference_counts_missing_side_zero_trade_as_one() {
    use exchange::outcome_orders::SpotPrices;
    let (mut ex, _, s) = indexed();
    insert(&mut ex, 1, Side::Bid, 47_000_000);
    insert(&mut ex, 2, Side::Ask, 52_000_000);
    insert_at(&mut ex, SpotAsset(1), 3, Side::Bid, 49_000_000);
    insert_at(&mut ex, SpotAsset(1), 4, Side::Ask, 51_000_000);
    // 0x3c06980 turns side zero's missing trade into 100_000_000, which passes
    // the test at 0x3c1178b. The median of 0, 49, 49, 51, 51 and 100 million
    // is used, not the second book's own reference (49_000_000).
    assert_eq!(
        ex.spot_order_prices(SpotAsset(1), &s).unwrap(),
        SpotPrices {
            bid: 49_000_000,
            ask: 51_000_000,
            reference: 50_000_000
        }
    );
}
