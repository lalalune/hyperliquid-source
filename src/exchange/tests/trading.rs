//! RE-010, node #115. Batch at 0x2d417c0, row at 0x28946b0.
use exchange::{
    action_dispatch::{
        aliases::{AliasTable, Overrides},
        checks::{DexState, Market, TradingState},
        order_batch::Batch,
        selection::{ActionView, Admission, HandlerArgs, HandlerResult},
    },
    action_wire::user::orders::{Builder, Grouping},
    assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Side},
    clock::ExchangeTime,
    dex_registry::schema::DexMetadata,
    orchestrator::{Exchange, PerpDexClearinghouse},
    trading::{AccountGate, OrderContext, OrderError, OrderRisk, PreparedType},
    vaults::deposit::{PROTECTED_VAULT_SET_A, PROTECTED_VAULT_SET_B},
};
use OrderError::Status;

fn state() -> (Exchange, OrderContext) {
    let mut ex = Exchange::new();
    let ch = PerpDexClearinghouse {
        perp_meta: PerpMeta::new(
            Pdi(0),
            vec![PerpAssetMeta {
                name: "ABC".into(),
                sz_decimals: 2,
                max_leverage: 25,
            }],
        ),
        oracle_prices: vec![10_000],
        ..Default::default()
    };
    ex.dex_registry
        .register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            ch,
        )
        .unwrap();
    let risk = OrderRisk {
        first_tier_leverage: Some(9),
        account_gate: None,
    };
    let t = ExchangeTime::from_words([0x7fff_d6de, 0, 5]).unwrap();
    (
        ex,
        OrderContext {
            user: [0x23; 20],
            markets: [(PerpAsset(0), risk)].into(),
            band: 0.25,
            account_mode: 2,
            now: t,
            activation_time: t,
            counter: 5001,
            activation_counter: 5001,
            base_counter: 1,
        },
    )
}

fn row(price: u64, size: u64) -> [u8; 56] {
    let mut input = [0; 56];
    input[0] = 2;
    input[9] = 2;
    input[16..24].copy_from_slice(&price.to_le_bytes());
    input[24..32].copy_from_slice(&size.to_le_bytes());
    input[53] = 1;
    input
}

#[test]
fn arm_14_dispatch_to_normal_tpsl_group() {
    let (ex, context) = state();
    let mut header = [0; 96];
    header[0] = 0x94;
    header[24] = 2;
    header[39] = 0x80; // absent builder
    header[88] = 1;
    let mut parent = row(100_000_000, 3_000_000);
    parent[36] = 1;
    parent[52] = 7;
    let mut child = row(105_000_000, 0);
    child[..8].copy_from_slice(&110_000_000_u64.to_le_bytes());
    child[8] = 1;
    child[9] = 1;
    child[53] = 0;
    child[54] = 1;
    let mut state = TradingState::default();
    state.dexes.push(DexState {
        market_count: 1,
        ..Default::default()
    });
    state.users.insert(context.user, None);
    let mut admission = Admission {
        overrides: Overrides::Tree(&Default::default()),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        selector: &Default::default(),
        restricted: &Default::default(),
        state: &mut state,
        accounts: &mut Default::default(),
    };
    let rows = [parent, child];
    let result = admission
        .handle(
            ActionView {
                rows: rows.as_flattened(),
                ..ActionView::inline(&header)
            },
            context.user,
            &Default::default(),
            |_, _| panic!("unexpected lookup"),
            |call| {
                assert_eq!(call.original, context.user);
                let HandlerArgs::Order(batch) = call.arguments else {
                    panic!("arm 14")
                };
                ex.prepare_perp_batch(&batch, &context, |_, _, _| {
                    panic!("unexpected authorization")
                })
            },
        )
        .unwrap();
    let HandlerResult::Forwarded(Ok(orders)) = result else {
        panic!("{result:?}")
    };
    assert_eq!(orders.len(), 2);
    assert_eq!(
        (orders[0].price, orders[0].lots, orders[0].side),
        (10_000, 3, Side::Bid)
    );
    assert_eq!(orders[0].client_id.unwrap()[15], 7);
    assert_eq!(
        orders[1].order_type,
        PreparedType::Trigger {
            price: 11_000,
            market: true,
            kind: 1
        }
    );
    assert_eq!((orders[1].lots, orders[1].side), (0, Side::Ask));
    assert_eq!(orders[1].prepared_row()[..8], [0; 8]);
}

#[test]
fn price_size_trigger_halt_and_id_have_distinct_precedence() {
    let (mut ex, mut c) = state();
    ex.dex_registry
        .get_mut(exchange::dex_registry::registry::Pdi::MAIN)
        .unwrap()
        .clearinghouse
        .halted_perps
        .insert(PerpAsset(0));
    let mut r = row(100_000_001, 1);
    r[9] = 0;
    r[0] = 0;
    r[36] = 1;
    c.user = PROTECTED_VAULT_SET_A[0];
    assert_eq!(ex.prepare_perp_order(&r, &c), Err(Status(0x19c)));
    r[54] = 1;
    assert_eq!(ex.prepare_perp_order(&r, &c), Err(Status(0x69)));
    r[16] -= 1;
    assert_eq!(ex.prepare_perp_order(&r, &c), Err(Status(0x6a)));
    r[24] = 0;
    assert_eq!(ex.prepare_perp_order(&r, &c), Err(Status(0x69)));
    r[9] = 2;
    assert_eq!(ex.prepare_perp_order(&r, &c), Err(Status(0x75)));
    c.user = [0; 20];
    r[54] = 0;
    assert_eq!(ex.prepare_perp_order(&r, &c), Err(Status(0x62)));
}

#[test]
fn notional_equalities_and_different_user_lists() {
    let (ex, mut c) = state();
    let mut r = row(100_000_000, 50_000_000_000_000);
    r[0] = 1;
    assert!(ex.prepare_perp_order(&r, &c).is_ok());
    r[24..32].copy_from_slice(&50_000_001_000_000_u64.to_le_bytes());
    assert_eq!(
        ex.prepare_perp_order(&r, &c),
        Err(OrderError::Notional {
            limit_bits: 500_000_f64.to_bits()
        })
    );
    r[0] = 2;
    assert!(ex.prepare_perp_order(&r, &c).is_ok());
    r[0] = 1;
    c.band = 0.;
    for user in PROTECTED_VAULT_SET_B {
        c.user = user;
        assert!(ex.prepare_perp_order(&r, &c).is_ok());
    }
    for user in PROTECTED_VAULT_SET_A {
        c.user = user;
        assert_eq!(ex.prepare_perp_order(&r, &c), Err(Status(0x19c)));
    }
}

#[test]
fn account_gate_and_active_user_limit_precede_client_id() {
    let (ex, mut c) = state();
    let mut r = row(100_000_000, 1_000_000);
    r[36] = 1;
    c.account_mode = 1;
    let gate = AccountGate {
        enabled: false,
        count: 7,
        limit: 7,
        present: false,
    };
    c.markets.get_mut(&PerpAsset(0)).unwrap().account_gate = Some(gate);
    assert_eq!(
        ex.prepare_perp_order(&r, &c),
        Err(OrderError::Market {
            external: 0,
            reason: (1 << 63) + 21
        })
    );
    r[54] = 1;
    assert_eq!(ex.prepare_perp_order(&r, &c), Err(Status(0x177)));
    c.markets.get_mut(&PerpAsset(0)).unwrap().account_gate = Some(AccountGate {
        present: true,
        ..gate
    });
    assert_eq!(ex.prepare_perp_order(&r, &c), Err(Status(0x84)));
}

#[test]
fn earlier_rows_and_bid_limit_precede_authorization() {
    let (ex, c) = state();
    let mut batch = Batch {
        first_market: Market::Perp(0),
        rows: vec![row(1, 0)],
        grouping: Grouping::P(100_000_001),
        builder: None,
    };
    assert_eq!(
        ex.prepare_perp_batch(&batch, &c, |_, _, _| panic!()),
        Err(Status(0x69))
    );
    batch.rows[0] = row(100_000_000, 1_000_000);
    assert_eq!(
        ex.prepare_perp_batch(&batch, &c, |_, _, _| panic!()),
        Err(Status(0xb6))
    );
    batch.grouping = Grouping::P(100_000_000);
    let result = ex.prepare_perp_batch(&batch, &c, |orders, builder, bid| {
        assert_eq!((orders.len(), builder, bid), (1, None, 100_000_000));
        Err(Status(0x158))
    });
    assert_eq!(result, Err(Status(0x158)));
}

#[test]
fn activation_and_saturating_fallback_do_not_enable_non_alo() {
    let (ex, mut c) = state();
    let mut r = row(100_000_000, 1_000_000);
    c.now = ExchangeTime::from_words([0x7fff_d6de, 0, 4]).unwrap();
    c.base_counter = u64::MAX - 4999;
    c.counter = u64::MAX - 1;
    assert_eq!(
        ex.prepare_perp_order(&r, &c),
        Err(OrderError::TradingMode(0))
    );
    c.counter += 1;
    assert_eq!(
        ex.prepare_perp_order(&r, &c),
        Err(OrderError::TradingMode(1))
    );
    r[0] = 0;
    assert!(ex.prepare_perp_order(&r, &c).is_ok());
    r[0] = 1;
    c.now = c.activation_time;
    assert!(ex.prepare_perp_order(&r, &c).is_ok());
}

// RE-010-node115-exchange-priority. Use live book insertions for both sides.
fn level(ex: &mut Exchange, side: Side, price: u64) {
    use exchange::{
        assets::{NoopOverflowSink, Px, Sz},
        orderbook::{tif_name_codec::Tif, InsertOrderRequest, UnboundedRiskOracle},
    };
    ex.perp_books
        .insert_order(
            PerpAsset(0),
            InsertOrderRequest {
                oid: price,
                user: [0x91; 20],
                side,
                limit_px: Px(price),
                sz: Sz(1),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 1,
                cloid: None,
                builder: None,
            },
            &mut UnboundedRiskOracle::default(),
            &mut NoopOverflowSink,
        )
        .unwrap();
}

#[test]
fn priority_uses_the_owner_after_pending_withdrawals() {
    use exchange::{
        action_dispatch::{accounts::AccountState, aliases::AliasRow},
        assets::{SpotTokenMeta, Token},
        builder_fees::OrderAccounts,
    };
    let (mut ex, context) = state();
    let mut input = row(100_000_000, 1_000_000);
    input[0] = 0;
    let batch = Batch {
        first_market: Market::Perp(0),
        rows: vec![input],
        grouping: Grouping::P(100_000_000),
        builder: None,
    };
    let owner = [0x57; 20];
    let aliases = AliasTable {
        rows: &[AliasRow {
            hash: 0,
            key: context.user,
            target: owner,
        }],
        controls: &[],
        buckets: &[],
        seeds: [0; 2],
    };
    let accounts = OrderAccounts {
        aliases: &aliases,
        perp_users: &[],
        spot_users: &Default::default(),
    };
    let mut users = AccountState::default();
    users.staking.user_balances.insert(context.user, u64::MAX);
    users.staking.user_balances.insert(owner, 2_001_000);
    let check = |ex: &Exchange, users: &AccountState| {
        ex.validate_perp_orders(&batch, &context, &accounts, users)
    };
    level(&mut ex, Side::Bid, 9999);
    assert_eq!(
        check(&ex, &users),
        Err(OrderError::MissingMidpoint { external: 0 })
    );
    level(&mut ex, Side::Ask, 10002);
    assert_eq!(check(&ex, &users), Err(Status(0x10a)));
    ex.end_state.special_token = Some(1);
    ex.spot_meta.tokens = vec![
        SpotTokenMeta {
            sz_decimals: 8,
            wei_decimals: 8,
        },
        SpotTokenMeta {
            sz_decimals: 2,
            wei_decimals: 4,
        },
    ];
    ex.token_prices.insert(Token(1), 100);
    // ceil(1_000_000 * 1.0) * 1.001 truncates to 1_000_999.
    assert_eq!(
        ex.priority_requirement(&[(PerpAsset(0), 10_000)], 100_000_000),
        Ok(2_000_999)
    );
    users.staking.pending_withdrawals.insert(owner, 1);
    assert_eq!(check(&ex, &users).unwrap().len(), 1);
    users.staking.pending_withdrawals.insert(owner, 2);
    assert_eq!(check(&ex, &users), Err(Status(0xb8)));
    assert_eq!(ex.perp_books.bbo(&PerpAsset(0)).0.unwrap().0, 9999);
}

#[test]
fn priority_midpoint_size_and_conversion_boundaries() {
    use exchange::assets::{SpotTokenMeta, Token};
    let (mut ex, context) = state();
    let mut order = ex
        .prepare_perp_order(&row(100_000_000, 1_000_000), &context)
        .unwrap();
    order.asset = PerpAsset(10000);
    assert_eq!(
        ex.perp_priority_cost(&order),
        Err(OrderError::MissingMidpoint { external: 110000 })
    );
    order.lots = 0;
    assert_eq!(ex.perp_priority_cost(&order), Err(Status(0x62)));
    order.asset = PerpAsset(0);
    level(&mut ex, Side::Bid, 10101);
    level(&mut ex, Side::Ask, 10104);
    order.lots = 2;
    assert_eq!(ex.perp_priority_cost(&order), Ok(20_204));
    order.lots = u64::MAX;
    assert_eq!(ex.perp_priority_cost(&order), Err(Status(0x6d)));
    ex.end_state.special_token = Some(0);
    ex.spot_meta.tokens = vec![SpotTokenMeta {
        sz_decimals: 8,
        wei_decimals: 8,
    }];
    let costs = [(PerpAsset(0), u64::MAX / 10_000)];
    assert!(ex.priority_requirement(&costs, 100_000_000).is_ok());
    assert_eq!(
        ex.priority_requirement(&costs.repeat(101), 1),
        Err(Status(0x6d))
    );
    assert_eq!(
        ex.priority_requirement(&costs.repeat(100), 100_000_000),
        Ok(u64::MAX)
    );
    assert_eq!(
        ex.priority_requirement(&costs, 101_000_001),
        Err(Status(0x154))
    );
    ex.token_prices.insert(Token(0), 0);
    assert_eq!(
        ex.priority_requirement(&costs, 1),
        Err(OrderError::InvalidLayout)
    );
}

#[test]
fn market_trigger_ask_advances_even_on_an_exact_tick() {
    // At 0x2894ca3 the adjusted trigger is 9,000. The upper bound for
    // the second notional comparison is 9,001, just enough to fail.
    let (ex, context) = state();
    let mut ask = row(90_000_000, 555_555_555_000_000);
    ask[..8].copy_from_slice(&100_000_000_u64.to_le_bytes());
    ask[8] = 1;
    ask[9] = 1;
    ask[53] = 0;
    assert_eq!(
        ex.prepare_perp_order(&ask, &context),
        Err(OrderError::Notional {
            limit_bits: 5_000_000_f64.to_bits()
        })
    );
    ask[8] = 0;
    assert!(ex.prepare_perp_order(&ask, &context).is_ok());
    ask[8] = 1;
    let lots = 5_000_000_000_000_u64 / 9_001;
    ask[24..32].copy_from_slice(&(lots * 1_000_000).to_le_bytes());
    assert!(ex.prepare_perp_order(&ask, &context).is_ok());
}

#[test]
fn margin_admission_follows_whole_batch_validation() {
    use exchange::{
        builder_fees::OrderAccounts, dex_registry::registry::Pdi as Slot,
        margin_acceptance::PerpSubmissionError,
    };
    let (mut ex, context) = state();
    let mut batch = Batch {
        first_market: Market::Perp(0),
        rows: vec![row(100_000_000, 3_000_000), row(1, 0)],
        grouping: Grouping::Na,
        builder: None,
    };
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
    let state = Default::default();
    let present = |ex: &Exchange| {
        ex.dex_registry
            .get(Slot::MAIN)
            .unwrap()
            .clearinghouse
            .funding
            .accounts
            .contains_key(&context.user)
    };
    assert!(matches!(
        ex.admit_perp_orders(&batch, &context, &accounts, &state),
        Err(PerpSubmissionError::Preparation(_))
    ));
    assert!(!present(&ex));
    batch.rows.pop();
    assert_eq!(
        ex.admit_perp_orders(&batch, &context, &accounts, &state)
            .unwrap()
            .len(),
        1
    );
    assert!(present(&ex));
}

#[test]
fn gate_perp_margin_writes_precede_attempts_and_rejection_is_per_order() {
    use exchange::{
        builder_fees::OrderAccounts,
        dex_registry::registry::Pdi as Slot,
        placement::Placement,
        placement_gate::{PlacementCounters, PlacementEvent, PlacementMetrics},
    };
    let (mut ex, context) = state();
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
    let mut state = exchange::action_dispatch::accounts::AccountState::default();
    let mut batch = Batch {
        first_market: Market::Perp(0),
        rows: vec![row(100_000_000, 3_000_000), row(1, 0)],
        grouping: Grouping::Na,
        builder: None,
    };
    let mut observed = Vec::new();
    let mut record = |event: PlacementEvent| {
        assert_eq!(event.user, context.user);
        observed.push(event.result);
    };
    ex.submit_ordinary_perp_orders(
        &batch,
        &context,
        &accounts,
        &mut state,
        Some(&mut record),
        |_, _, _| panic!(),
    )
    .unwrap_err();
    assert_eq!(ex.placement_counters, PlacementCounters::default());
    batch.rows[1] = row(100_000_000, 2_000_000);
    ex.placement_counters.attempts = u64::MAX;
    let result = ex
        .submit_ordinary_perp_orders(
            &batch,
            &context,
            &accounts,
            &mut state,
            Some(&mut record),
            |ex, _, r| {
                assert!(ex
                    .dex_registry
                    .get(Slot::MAIN)
                    .unwrap()
                    .clearinghouse
                    .funding
                    .accounts
                    .contains_key(&r.user));
                assert_eq!(ex.placement_counters.attempts, u64::MAX);
                assert_eq!(ex.placement_counters.successes, 0);
                if r.index == 0 {
                    return Err(OrderError::Status(0x6d));
                }
                Ok(Placement {
                    oid: 91,
                    client_id: None,
                    fills: vec![],
                    check_resting_priority: false,
                })
            },
        )
        .unwrap();
    assert_eq!(
        ex.placement_counters,
        PlacementCounters {
            attempts: u64::MAX,
            successes: 1
        }
    );
    assert_eq!(result.replies[0], Err(OrderError::Status(0x6d)));
    assert_eq!(result.replies[1].unwrap().oid, 91);
    assert_eq!(
        observed,
        [
            Err(OrderError::Status(0x6d)),
            Ok(PlacementMetrics {
                side: Side::Bid,
                notional: 0.02,
                relative_midpoint: None
            })
        ]
    );
    assert!(ex.priority_totals.is_empty());
}

#[test]
fn placement_account_batch_preserves_rejected_windows_and_operation_depth() {
    use exchange::{
        action_dispatch::{
            account_preparation::Ledgers, account_windows::Limits, selection::HandlerContext,
            set_referrer::Moment,
        },
        builder_fees::OrderAccounts,
    };
    let (mut ex, ctx) = state();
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
        state: &mut TradingState::default(),
        accounts: &mut Default::default(),
    };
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
    let mut book = Ledgers::default();
    let mut handler = HandlerContext {
        now: Moment::new(719163, 25, 0),
        transfer_classes: [(ctx.user, 3)].into(),
        account_limits: Some(Limits {
            periods_ms: [1000, 60000],
            maxima: [0, 0],
        }),
        ..Default::default()
    };
    let batch = Batch {
        first_market: Market::Perp(0),
        rows: vec![row(100_000_000, 3_000_000)],
        grouping: Grouping::Na,
        builder: None,
    };
    let rejected = ex
        .submit_ordinary_perp_orders(&batch, &ctx, &accounts, &mut gate, None, |ex, gate, r| {
            ex.place_in_account(r, gate, &handler, &mut book, |_, _, _, _| panic!())
        })
        .unwrap();
    assert_eq!(rejected.replies, [Err(Status(0x186))]);
    assert_eq!(
        gate.accounts.windows.users[&ctx.user]
            .windows
            .map(|w| w.count),
        [1, 1]
    );
    assert_eq!(gate.accounts.windows.accepted, 0);
    assert_eq!(gate.accounts.outcomes.split_count, 0);
    handler.flag_7b9 = true;
    let second = ex
        .submit_ordinary_perp_orders(&batch, &ctx, &accounts, &mut gate, None, |ex, gate, r| {
            ex.place_in_account(r, gate, &handler, &mut book, |_, gate, _, _| {
                assert_eq!(gate.accounts.outcomes.split_count, 1);
                Err((1 << 63) | 9)
            })
        })
        .unwrap();
    assert_eq!(
        second.replies,
        [Err(OrderError::Market {
            external: 0,
            reason: (1 << 63) | 9
        })]
    );
    assert_eq!(gate.accounts.outcomes.split_count, 0);
    assert_eq!(
        gate.accounts.windows.users[&ctx.user]
            .windows
            .map(|w| w.count),
        [1, 1]
    );
    assert_eq!(ex.placement_counters.attempts, 2);
    assert_eq!(ex.placement_counters.successes, 0);
}

#[test]
fn pretrade_rechecks_the_book_and_restores_depth_around_limit_admission() {
    use exchange::{
        action_dispatch::{account_preparation::Ledgers, selection::HandlerContext},
        builder_fees::OrderAccounts,
        perp_pretrade::PerpPretrade,
        placement::Placement,
    };
    let (mut ex, ctx) = state();
    let house = &mut ex
        .dex_registry
        .get_mut(exchange::dex_registry::registry::Pdi(0))
        .unwrap()
        .clearinghouse;
    house.margin.table_ids = vec![50];
    house
        .margin
        .trade_tiers
        .insert(50, vec![trade_tier(9, None)]);
    house
        .funding
        .accounts
        .entry(ctx.user)
        .or_default()
        .cross_balance = 2_000_000;
    let aliases = AliasTable {
        rows: &[],
        controls: &[],
        buckets: &[],
        seeds: [0; 2],
    };
    let accounts = OrderAccounts {
        aliases: &aliases,
        perp_users: &[],
        spot_users: &Default::default(),
    };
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
        state: &mut TradingState::default(),
        accounts: &mut Default::default(),
    };
    let mut book = Ledgers::default();
    let handler = HandlerContext {
        transfer_classes: [(ctx.user, 0)].into(),
        ..Default::default()
    };
    let inputs = PerpPretrade {
        context: &ctx,
        priority_alo: false,
        risk_flag: true,
    };
    let mut alo = row(100_000_000, 1_000_000_000);
    alo[0] = 0;
    let batch = Batch {
        first_market: Market::Perp(0),
        rows: vec![alo, alo, row(100_000_000, 999_000_000)],
        grouping: Grouping::Na,
        builder: None,
    };
    let mut calls = 0;
    ex.next_order_id = 123;
    ex.dex_registry
        .get_mut(exchange::dex_registry::registry::Pdi(0))
        .unwrap()
        .clearinghouse
        .order_caps
        .reference_prices
        .insert(PerpAsset(0), 10000);
    let batch = ex
        .submit_ordinary_perp_orders(&batch, &ctx, &accounts, &mut gate, None, |ex, gate, r| {
            ex.place_perp_limit(
                r,
                gate,
                &handler,
                &mut book,
                inputs,
                |ex, gate, _, entry| {
                    let house = &ex
                        .dex_registry
                        .get(exchange::dex_registry::registry::Pdi(0))
                        .unwrap()
                        .clearinghouse;
                    let ledger = &house.margin.leverage_index[&ctx.user];
                    assert_eq!(ledger.aggregate, 1_111_111);
                    assert_eq!(ledger.assets[&0].side_quantities, [1000, 0]);
                    assert_eq!(entry.price.0, 10000);
                    let pending = entry.pending;
                    let order = pending.order;
                    assert_eq!(pending.oid, 123);
                    calls += 1;
                    assert_eq!(gate.accounts.outcomes.split_count, 1);
                    assert_eq!(
                        (order.lots, order.price, order.side),
                        (1000, 10000, Side::Bid)
                    );
                    assert!(order.risk_flag && !order.crosses && !order.immediate);
                    level(ex, Side::Ask, 10000);
                    Ok(Placement {
                        oid: pending.oid,
                        client_id: None,
                        fills: vec![],
                        check_resting_priority: false,
                    })
                },
            )
        })
        .unwrap();
    assert_eq!(calls, 1);
    assert_eq!(ex.next_order_id, 126);
    assert_eq!(batch.replies[0].unwrap().oid, 123);
    assert_eq!(
        batch.replies[1],
        Err(OrderError::PostOnlyCross {
            external: 0,
            bid_bits: 0,
            ask_bits: 1.0_f64.to_bits()
        })
    );
    assert_eq!(
        batch.replies[2],
        Err(OrderError::PerpMinimum {
            external: 0,
            limit_bits: 10.0_f64.to_bits()
        })
    );
    assert_eq!(gate.accounts.outcomes.split_count, 0);
    assert_eq!(ex.placement_counters.attempts, 3);
    assert_eq!(ex.placement_counters.successes, 1);
}

#[test]
fn pretrade_exact_close_and_clamp_use_the_funding_position() {
    use exchange::{
        funding_settlement_user::Position, perp_pretrade::PerpPretrade,
        placement::PlacementRequest, trading::PreparedOrder,
    };
    let (mut ex, ctx) = state();
    let house = &mut ex
        .dex_registry
        .get_mut(exchange::dex_registry::registry::Pdi(0))
        .unwrap()
        .clearinghouse;
    house
        .funding
        .accounts
        .entry(ctx.user)
        .or_default()
        .positions
        .insert(
            0,
            Position {
                size: -25,
                margin_mode: 0,
                isolated_balance: 0,
                funding_accumulators: [0; 3],
            },
        );
    level(&mut ex, Side::Ask, 9900);
    let check = |lots, reduce_only, tif| {
        let order = PreparedOrder {
            asset: PerpAsset(0),
            lots,
            order_type: PreparedType::Limit(tif),
            price: 10000,
            side: Side::Bid,
            reduce_only,
            client_id: Some([1; 16]),
        };
        let r = PlacementRequest {
            index: 0,
            user: ctx.user,
            order: &order,
            builder: None,
            bid: 0,
        };
        ex.check_perp_limit(
            &r,
            PerpPretrade {
                context: &ctx,
                priority_alo: false,
                risk_flag: false,
            },
        )
    };
    for lots in [0, 25, 26, 500] {
        assert_eq!(check(lots, true, 2).unwrap().lots, 25);
    }
    assert_eq!(check(25, false, 1).unwrap().lots, 25);
    for err in [check(24, true, 2), check(25, false, 2), check(26, false, 1)] {
        assert!(matches!(err, Err(OrderError::PerpMinimum { .. })));
    }
    assert!(matches!(
        check(1000, false, 2),
        Err(OrderError::PerpMinimum { .. })
    ));
    assert!(check(1011, false, 2).unwrap().crosses);
}

#[test]
fn caps_use_the_opening_remainder_and_live_oracle_after_pretrade() {
    use exchange::{
        dex_registry::registry::Pdi as Slot, funding_settlement_user::Position,
        perp_pretrade::PerpPretrade, placement::PlacementRequest, trading::PreparedOrder,
    };
    let (mut ex, ctx) = state();
    let asset = PerpAsset(0);
    level(&mut ex, Side::Ask, 10000);
    let order = PreparedOrder {
        asset,
        side: Side::Bid,
        lots: 1000,
        price: 10000,
        reduce_only: false,
        client_id: None,
        order_type: PreparedType::Limit(2),
    };
    let row = PlacementRequest {
        index: 0,
        user: ctx.user,
        order: &order,
        builder: None,
        bid: 0,
    };
    let checked = ex
        .check_perp_limit(
            &row,
            PerpPretrade {
                context: &ctx,
                priority_alo: false,
                risk_flag: false,
            },
        )
        .unwrap();
    let check = |exchange: &Exchange| exchange.check_perp_caps(&checked, &ctx, |_| panic!());
    let market = |code| {
        Err(OrderError::Market {
            external: 0,
            reason: (1_u64 << 63) | code,
        })
    };
    let ch = &mut ex.dex_registry.get_mut(Slot(0)).unwrap().clearinghouse;
    ch.order_caps.reset_interval_ms = std::num::NonZeroU64::new(500);
    ch.order_caps.override_per_second.insert(asset, 10_000_000);
    ch.order_caps.recent_oi.insert(asset, 1_000_000);
    ch.funding
        .accounts
        .entry(ctx.user)
        .or_default()
        .positions
        .insert(
            0,
            Position {
                size: -800,
                margin_mode: 0,
                isolated_balance: 0,
                funding_accumulators: [0; 3],
            },
        );
    // 200 opening lots at 10,000, doubled, plus 1,000,000 already recorded.
    assert_eq!(check(&ex), Ok(()));
    ex.dex_registry
        .get_mut(Slot(0))
        .unwrap()
        .clearinghouse
        .oracle_prices[0] += 1;
    assert_eq!(check(&ex), market(14));
    let ch = &mut ex.dex_registry.get_mut(Slot(0)).unwrap().clearinghouse;
    ch.order_caps.at_cap.insert(asset);
    ch.order_caps.reference_prices.insert(asset, 10000);
    assert_eq!(check(&ex), market(12));
    let ch = &mut ex.dex_registry.get_mut(Slot(0)).unwrap().clearinghouse;
    ch.funding
        .accounts
        .get_mut(&ctx.user)
        .unwrap()
        .positions
        .get_mut(&0)
        .unwrap()
        .size = -1000;
    assert_eq!(check(&ex), Ok(()));
    ex.dex_registry
        .get_mut(Slot(0))
        .unwrap()
        .clearinghouse
        .funding
        .accounts
        .clear();
    assert_eq!(check(&ex), market(11));
    ex.dex_registry
        .get_mut(Slot(0))
        .unwrap()
        .clearinghouse
        .order_caps
        .reference_prices
        .insert(asset, 9800);
    assert_eq!(check(&ex), market(13));
}

#[test]
fn order_id_saturates_and_keeps_the_rejected_input() {
    use exchange::{
        assets::{Px, Sz},
        orderbook::OrderDescription,
        perp_order_ids::PerpInsertion,
        perp_pretrade::PerpPretrade,
        placement::PlacementRequest,
        trading::PreparedOrder,
    };
    let (mut ex, mut context) = state();
    ex.next_order_id = u64::MAX - 1;
    let order = PreparedOrder {
        asset: PerpAsset(0),
        lots: 0,
        price: 10000,
        side: Side::Bid,
        reduce_only: true,
        order_type: PreparedType::Limit(2),
        client_id: Some([17; 16]),
    };
    let allocate = |ex: &mut Exchange, context: &OrderContext, order| {
        ex.allocate_perp_limit(
            &PlacementRequest {
                index: 0,
                user: context.user,
                order: &order,
                builder: None,
                bid: 0,
            },
            PerpPretrade {
                context,
                priority_alo: false,
                risk_flag: false,
            },
        )
    };
    let PerpInsertion::Rejected { error, event, .. } = allocate(&mut ex, &context, order).unwrap()
    else {
        panic!("reduce without position")
    };
    assert_eq!(
        error,
        OrderError::Market {
            external: 0,
            reason: (1 << 63) | 5
        }
    );
    assert_eq!(event.status, 21);
    assert_eq!(event.oid, u64::MAX - 1);
    assert_eq!(event.symbol, "ABC");
    assert_eq!(event.description, OrderDescription::Limit);
    assert_eq!((event.size, event.price), (0., 1.));
    assert!(event.unspecified && event.reduce_only);
    assert_eq!(event.client_id, order.client_id);
    assert_eq!(event.time, context.now);
    assert_eq!(ex.next_order_id, u64::MAX);
    let valid = PreparedOrder {
        lots: 1000,
        reduce_only: false,
        ..order
    };
    let PerpInsertion::Ready(ready) = allocate(&mut ex, &context, valid).unwrap() else {
        panic!("GTC")
    };
    let req = ready.as_book_request();
    assert_eq!(
        (req.oid, req.sz, req.limit_px),
        (u64::MAX, Sz(1000), Px(10000))
    );
    assert_eq!(req.cloid, order.client_id);
    assert_eq!(ex.next_order_id, u64::MAX);
    let PerpInsertion::Rejected { event, .. } = allocate(&mut ex, &context, order).unwrap() else {
        panic!()
    };
    assert_eq!((event.oid, ex.next_order_id), (u64::MAX, u64::MAX));
    ex.next_order_id = 201;
    context.markets.clear();
    assert_eq!(
        allocate(&mut ex, &context, valid),
        Err(OrderError::MissingRisk(valid.asset))
    );
    assert_eq!(ex.next_order_id, 201);
}

#[test]
fn match_entry_checks_count_before_rest_and_uses_two_ids_for_late_errors() {
    use exchange::{
        action_dispatch::schedule_cancel::Volume, assets::Px, dex_registry::registry::Pdi,
        perp_order_ids::PerpInsertion, perp_pretrade::PerpPretrade, placement::PlacementRequest,
        trading::PreparedOrder,
    };
    let (mut ex, context) = state();
    let asset = PerpAsset(0);
    let order = PreparedOrder {
        asset,
        lots: 1000,
        price: 50000,
        side: Side::Bid,
        reduce_only: false,
        order_type: PreparedType::Limit(2),
        client_id: None,
    };
    let user = context.user;
    let request = PlacementRequest {
        index: 0,
        user,
        order: &order,
        builder: None,
        bid: 0,
    };
    let enter = |ex: &mut Exchange| {
        ex.enter_perp_match(
            &request,
            PerpPretrade {
                context: &context,
                priority_alo: false,
                risk_flag: false,
            },
        )
    };
    ex.next_order_id = 777;
    assert_eq!(enter(&mut ex), Err(OrderError::MissingOracle(asset)));
    assert_eq!(ex.next_order_id, 777);
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.order_caps.reference_prices.insert(asset, 35000);
    house.order_caps.reset_interval_ms = std::num::NonZeroU64::new(1000);
    ex.open_orders.counts.insert(user, 1000);
    ex.open_orders.volumes.perpetual = vec![[(
        user,
        Volume {
            scaled: 499_999_999,
            raw: u64::MAX,
        },
    )]
    .into()];
    let PerpInsertion::Rejected { event, error, .. } = enter(&mut ex).unwrap() else {
        panic!("count")
    };
    assert_eq!(
        error,
        OrderError::Market {
            external: 0,
            reason: (1 << 63) | 24
        }
    );
    assert_eq!((event.oid, event.status, ex.next_order_id), (778, 36, 779));
    ex.open_orders
        .volumes
        .spot
        .insert(user, Volume { scaled: 1, raw: 0 });
    let PerpInsertion::Rejected { event, error, .. } = enter(&mut ex).unwrap() else {
        panic!("price")
    };
    assert_eq!(
        error,
        OrderError::Market {
            external: 0,
            reason: (1 << 63) | 19
        }
    );
    assert_eq!((event.oid, event.status, ex.next_order_id), (780, 31, 781));
    ex.open_orders.counts.insert(user, 6000);
    level(&mut ex, Side::Ask, 35000);
    let PerpInsertion::Ready(entry) = enter(&mut ex).unwrap() else {
        panic!("cross")
    };
    assert_eq!(entry.price, Px(35000));
    assert_eq!(entry.pending.order.price, 50000);
    assert_eq!((entry.pending.oid, ex.next_order_id), (781, 782));
    assert_eq!(ex.perp_books.bbo(&asset).1, Some(Px(35000)));
}

#[test]
fn match_entry_timed_price_expires_after_equality_and_dual_bands_both_apply() {
    use exchange::{assets::Px, dex_registry::registry::Pdi, perp_match_entry::MatchBands};
    let (mut ex, mut ctx) = state();
    let asset = PerpAsset(0);
    let stamp = |seconds, ns| ExchangeTime::from_words([0xf6401a, seconds, ns]).unwrap();
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.order_caps.reference_prices.insert(asset, 50000);
    house.match_bands.insert(
        asset,
        MatchBands {
            timed_price: Some((Px(35000), stamp(1500, 500))),
            ..Default::default()
        },
    );
    let allows = |ex: &Exchange, ctx: &OrderContext, side| {
        ex.perp_price_allowed(asset, side, Px(50000), ctx).unwrap()
    };
    ctx.now = stamp(1560, 500);
    assert!(!allows(&ex, &ctx, Side::Bid));
    assert!(allows(&ex, &ctx, Side::Ask));
    ctx.now = stamp(1560, 501);
    assert!(allows(&ex, &ctx, Side::Bid));
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.oracle_prices[0] = 50000;
    house.order_caps.reference_prices.insert(asset, 16000);
    house.match_bands.insert(
        asset,
        MatchBands {
            flagged: true,
            ..Default::default()
        },
    );
    assert!(!allows(&ex, &ctx, Side::Bid));
    assert!(allows(&ex, &ctx, Side::Ask));
}

#[test]
fn match_entry_preserves_requested_lots_after_clamping_reductions() {
    use exchange::{
        dex_registry::registry::Pdi, funding_settlement_user::Position,
        perp_order_ids::PerpInsertion, perp_pretrade::PerpPretrade, placement::PlacementRequest,
        trading::PreparedOrder,
    };
    let (mut ex, context) = state();
    let asset = PerpAsset(0);
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.order_caps.reference_prices.insert(asset, 50000);
    house
        .funding
        .accounts
        .entry(context.user)
        .or_default()
        .positions
        .insert(
            0,
            Position {
                size: -20,
                margin_mode: 0,
                isolated_balance: 0,
                funding_accumulators: [0; 3],
            },
        );
    for cross in [false, true] {
        if cross {
            level(&mut ex, Side::Ask, 49000);
        }
        for (lots, expected) in [(1000, 1000), (0, 20)] {
            let order = PreparedOrder {
                asset,
                lots,
                price: 50000,
                side: Side::Bid,
                reduce_only: true,
                client_id: None,
                order_type: PreparedType::Limit(2),
            };
            let request = PlacementRequest {
                index: 0,
                user: context.user,
                order: &order,
                builder: None,
                bid: 0,
            };
            let inputs = PerpPretrade {
                context: &context,
                priority_alo: false,
                risk_flag: false,
            };
            let PerpInsertion::Ready(entry) = ex.enter_perp_match(&request, inputs).unwrap() else {
                panic!("exact close")
            };
            assert_eq!(entry.pending.order.crosses, cross);
            assert_eq!(
                (entry.pending.order.lots, entry.requested_lots),
                (20, expected)
            );
        }
    }
}

#[test]
fn rest_risk_keeps_two_failure_reasons_and_reserves_only_once() {
    use exchange::{
        dex_registry::registry::Pdi, perp_order_ids::PerpInsertion, perp_pretrade::PerpPretrade,
        perp_rest_risk::TradeLimits, placement::PlacementRequest, trading::PreparedOrder,
    };
    let (mut ex, ctx) = state();
    ex.next_order_id = 777;
    let asset = PerpAsset(0);
    let order = PreparedOrder {
        asset,
        side: Side::Bid,
        price: 10000,
        lots: 1000,
        reduce_only: false,
        order_type: PreparedType::Limit(2),
        client_id: None,
    };
    let request = PlacementRequest {
        index: 0,
        user: ctx.user,
        order: &order,
        bid: 0,
        builder: None,
    };
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.order_caps.reference_prices.insert(asset, 10000);
    house.order_caps.reset_interval_ms = std::num::NonZeroU64::new(1000);
    let inputs = PerpPretrade {
        context: &ctx,
        priority_alo: false,
        risk_flag: false,
    };
    let stage = |ex: &mut Exchange, first, second| {
        ex.stage_perp_limit(
            &request,
            inputs,
            |_, entry| {
                assert!(!entry.pending.order.crosses);
                Ok(TradeLimits { first, second })
            },
            |_| panic!("overflow"),
        )
        .unwrap()
    };
    for (second, reason, oid, status) in [(999, 3, 778, 19), (1000, 4, 780, 20)] {
        let PerpInsertion::Rejected { error, event, .. } = stage(&mut ex, 999, second) else {
            panic!("capacity")
        };
        assert_eq!(
            error,
            OrderError::Market {
                external: 0,
                reason: (1 << 63) | reason
            }
        );
        assert_eq!((event.oid, event.status), (oid, status));
        assert!(ex
            .dex_registry
            .get(Pdi(0))
            .unwrap()
            .clearinghouse
            .margin
            .leverage_index
            .is_empty());
    }
    let PerpInsertion::Ready(entry) = stage(&mut ex, 1000, 1000) else {
        panic!("equal capacity")
    };
    assert_eq!((entry.pending.oid, ex.next_order_id), (781, 782));
    let index = |ex: &Exchange| {
        ex.dex_registry
            .get(Pdi(0))
            .unwrap()
            .clearinghouse
            .margin
            .leverage_index[&ctx.user]
            .clone()
    };
    let ledger = index(&ex);
    assert_eq!(ledger.aggregate, 1_111_111);
    assert_eq!(ledger.assets[&0].side_quantities, [1000, 0]);
    assert_eq!(ledger.assets[&0].side_values, [10_000_000, 0]);
    assert_eq!(ledger.assets[&0].leverage, 9);
    level(&mut ex, Side::Ask, 10000);
    let PerpInsertion::Ready(entry) = stage(&mut ex, 0, 0) else {
        panic!("cross")
    };
    assert!(entry.pending.order.crosses);
    assert_eq!(index(&ex), ledger);
}

#[test]
fn rest_risk_clamp_debits_requested_quantity_and_saturates_before_subtracting() {
    use exchange::{
        clearinghouse::leverage_aggregate::{Row, User},
        dex_registry::registry::Pdi,
        funding_settlement_user::Position,
        margin_acceptance::PositionTerms,
        perp_order_ids::PerpInsertion,
        perp_pretrade::PerpPretrade,
        perp_rest_risk::{RestOverflow, TradeLimits},
        placement::PlacementRequest,
        trading::PreparedOrder,
    };
    let (mut ex, ctx) = state();
    let asset = PerpAsset(0);
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.order_caps.reference_prices.insert(asset, 10000);
    house
        .funding
        .accounts
        .entry(ctx.user)
        .or_default()
        .positions
        .insert(
            0,
            Position {
                size: -20,
                margin_mode: 0,
                isolated_balance: 0,
                funding_accumulators: [0; 3],
            },
        );
    house.margin.terms.insert(
        (ctx.user, asset),
        PositionTerms {
            leverage: 10,
            table_id: 4,
        },
    );
    house.margin.leverage_index.insert(
        ctx.user,
        User {
            aggregate: u64::MAX,
            assets: [(
                0,
                Row {
                    price: 10000,
                    side_quantities: [0, 10],
                    side_values: [0, 100000],
                    size: -20,
                    leverage: 10,
                },
            )]
            .into(),
        },
    );
    let order = PreparedOrder {
        asset,
        price: 10000,
        lots: 1000,
        side: Side::Bid,
        order_type: PreparedType::Limit(2),
        reduce_only: true,
        client_id: None,
    };
    let request = PlacementRequest {
        index: 0,
        user: ctx.user,
        order: &order,
        bid: 0,
        builder: None,
    };
    let inputs = PerpPretrade {
        context: &ctx,
        priority_alo: false,
        risk_flag: false,
    };
    let mut log = Vec::new();
    let result = ex
        .stage_perp_limit(
            &request,
            inputs,
            |_, e| {
                assert_eq!((e.pending.order.lots, e.requested_lots), (20, 1000));
                Ok(TradeLimits {
                    first: 20,
                    second: 20,
                })
            },
            |v| log.push(v),
        )
        .unwrap();
    assert!(matches!(result, PerpInsertion::Ready(_)));
    let index = &ex
        .dex_registry
        .get(Pdi(0))
        .unwrap()
        .clearinghouse
        .margin
        .leverage_index[&ctx.user];
    assert_eq!(index.assets[&0].side_quantities, [1000, 10]);
    assert_eq!(index.assets[&0].side_values, [10_000_000, 100000]);
    assert_eq!(index.aggregate, u64::MAX - 10000);
    assert_eq!(log, [RestOverflow::Aggregate]);
}

fn trade_tier(max_leverage: u8, cap: Option<u64>) -> exchange::perp_trade_limits::TradeTier {
    exchange::perp_trade_limits::TradeTier {
        margin: exchange::clearinghouse::margin_user_state::MarginTier {
            lower_bound: 0,
            max_leverage,
            maintenance_deduction: 0,
        },
        cap,
    }
}

#[test]
fn trade_limits_distinguish_closing_lots_and_reservations() {
    use exchange::{
        clearinghouse::leverage_aggregate::{Row, User},
        dex_registry::registry::Pdi,
        funding_settlement_user::Position,
        margin_acceptance::PositionTerms,
        perp_rest_risk::TradeLimits,
        perp_trade_limits::{TradeKind, TradeRequest},
    };
    let (mut ex, ctx) = state();
    let asset = PerpAsset(0);
    let user = ctx.user;
    let mut query = TradeRequest {
        user,
        asset,
        side: Side::Bid,
        kind: TradeKind::Match,
        price: 50_000,
        extra_balance: None,
        fee_rate: 0.,
    };
    assert_eq!(ex.perp_trade_limits(query), Err(OrderError::InvalidLayout));
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.margin.table_ids = vec![50];
    house
        .margin
        .trade_tiers
        .insert(50, vec![trade_tier(25, Some(10_000_000))]);
    house.oracle_prices[0] = 50_000;
    let account = house.funding.accounts.entry(user).or_default();
    account.cross_balance = 3_000_000;
    account.positions.insert(
        0,
        Position {
            margin_mode: 0,
            size: -20,
            isolated_balance: 0,
            funding_accumulators: [0; 3],
        },
    );
    house.margin.terms.insert(
        (user, asset),
        PositionTerms {
            leverage: 10,
            table_id: 50,
        },
    );
    let row = Row {
        price: 48_000,
        side_values: [1_200_000, 1_800_000],
        side_quantities: [25, 40],
        size: 5,
        leverage: 15,
    };
    house.margin.leverage_index.insert(
        user,
        User {
            aggregate: 300_000,
            assets: [(0, row)].into(),
        },
    );
    assert_eq!(
        ex.perp_trade_limits(query).unwrap(),
        TradeLimits {
            first: 220,
            second: 420
        }
    );
    let resting = |lots| TradeKind::Resting {
        lots,
        reduce_only: false,
    };
    query.kind = resting(1000);
    assert_eq!(
        ex.perp_trade_limits(query).unwrap(),
        TradeLimits {
            first: 196,
            second: 362
        }
    );
    ex.dex_registry
        .get_mut(Pdi(0))
        .unwrap()
        .clearinghouse
        .funding
        .accounts
        .get_mut(&user)
        .unwrap()
        .positions
        .get_mut(&0)
        .unwrap()
        .size = -50;
    for (lots, limit) in [(25, 150), (26, 92)] {
        query.kind = resting(lots);
        assert_eq!(
            ex.perp_trade_limits(query).unwrap(),
            TradeLimits {
                first: limit,
                second: limit
            }
        );
    }
}

#[test]
fn trade_limits_losing_close_checks_maintenance_and_backstop() {
    use exchange::{
        dex_registry::registry::Pdi,
        funding_settlement_user::Position,
        margin_acceptance::PositionTerms,
        perp_rest_risk::TradeLimits,
        perp_trade_limits::{TradeKind, TradeRequest},
    };
    let (mut ex, ctx) = state();
    let user = ctx.user;
    let asset = PerpAsset(0);
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.margin.table_ids = vec![50];
    house
        .margin
        .trade_tiers
        .insert(50, vec![trade_tier(25, Some(10_000_000))]);
    house.oracle_prices[0] = 50_000;
    let account = house.funding.accounts.entry(user).or_default();
    account.positions.insert(
        0,
        Position {
            margin_mode: 0,
            size: -20,
            isolated_balance: 0,
            funding_accumulators: [0; 3],
        },
    );
    house.margin.terms.insert(
        (user, asset),
        PositionTerms {
            leverage: 10,
            table_id: 50,
        },
    );
    for (cash, price, limit) in [
        (1_019_000, 52_500, 3),
        (1_014_000, 50_700, 20),
        (1_020_001, 50_900, 20),
        (1_010_000, 50_900, 0),
        (1_150_000, 60_000, 10),
    ] {
        ex.dex_registry
            .get_mut(Pdi(0))
            .unwrap()
            .clearinghouse
            .funding
            .accounts
            .get_mut(&user)
            .unwrap()
            .cross_balance = cash;
        let query = TradeRequest {
            user,
            asset,
            side: Side::Bid,
            kind: TradeKind::Match,
            price,
            extra_balance: None,
            fee_rate: 0.,
        };
        assert_eq!(
            ex.perp_trade_limits(query).unwrap(),
            TradeLimits {
                first: limit,
                second: limit
            }
        );
    }
}

#[test]
fn match_size_queries_maker_first_and_preserves_partial_taker_errors() {
    use exchange::{
        assets::{Px, Sz},
        dex_registry::registry::Pdi,
        funding_settlement_user::Position,
        margin_acceptance::PositionTerms,
        orderbook::tif_name_codec::Tif,
        perp_match_entry::PerpMatchEntry,
        perp_match_size::MakerStatus,
        perp_order_ids::PerpBookOrder,
        perp_pretrade::PerpRiskOrder,
    };
    let (mut ex, ctx) = state();
    let asset = PerpAsset(0);
    level(&mut ex, Side::Ask, 50000);
    let mut maker = ex
        .perp_books
        .get(&asset)
        .unwrap()
        .get_order(50000)
        .unwrap()
        .clone();
    maker.sz = Sz(100);
    maker.orig_sz = Sz(100);
    let entry = PerpMatchEntry {
        pending: PerpBookOrder {
            builder: None,
            oid: 123,
            order: PerpRiskOrder {
                user: ctx.user,
                asset,
                lots: 150,
                price: 52000,
                side: Side::Bid,
                immediate: false,
                crosses: true,
                risk_flag: false,
                reduce_only: false,
                tif: Tif::Gtc,
                timestamp: 0,
                client_id: None,
                bid: 0,
            },
        },
        price: Px(50000),
        requested_lots: 150,
    };
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.margin.table_ids = vec![50];
    house
        .margin
        .trade_tiers
        .insert(50, vec![trade_tier(25, Some(10_000_000))]);
    house.oracle_prices[0] = 50_000;
    for (user, size) in [(maker.user, 20), (ctx.user, 120)] {
        let account = house.funding.accounts.entry(user).or_default();
        account.cross_balance = 3_000_000;
        account.positions.insert(
            0,
            Position {
                size,
                margin_mode: 0,
                isolated_balance: 0,
                funding_accumulators: [0; 3],
            },
        );
        house.margin.terms.insert(
            (user, asset),
            PositionTerms {
                leverage: 10,
                table_id: 50,
            },
        );
    }
    let mut seen = vec![];
    let result = ex
        .size_perp_match(&entry, &maker, 150, |q| {
            seen.push((q.oid, q.side, q.taker));
            Ok(if q.taker { 300000 } else { 100000 })
        })
        .unwrap();
    assert_eq!(seen, [(50000, Side::Ask, false), (123, Side::Bid, true)]);
    assert_eq!(
        (result.maker, result.fill_lots, result.taker_lots),
        (MakerStatus::Unchanged, 80, 80)
    );
    let rejected = |code: u64| {
        Some(OrderError::Market {
            external: 0,
            reason: (1 << 63) | code,
        })
    };
    assert_eq!(result.taker_error, rejected(4));
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    let taker = house.funding.accounts.get_mut(&ctx.user).unwrap();
    taker.positions.get_mut(&0).unwrap().size = 0;
    taker.cross_balance = 400000;
    let result = ex.size_perp_match(&entry, &maker, 150, |_| Ok(0)).unwrap();
    assert_eq!((result.fill_lots, result.taker_error), (80, rejected(3)));
    maker.reduce_only = true;
    for (left, status) in [(20, MakerStatus::Unchanged), (21, MakerStatus::ReduceOnly)] {
        let result = ex.size_perp_match(&entry, &maker, left, |_| Ok(0)).unwrap();
        assert_eq!(
            (result.maker, result.fill_lots, result.taker_lots),
            (status, 20, left)
        );
    }
    ex.dex_registry
        .get_mut(Pdi(0))
        .unwrap()
        .clearinghouse
        .funding
        .accounts
        .get_mut(&maker.user)
        .unwrap()
        .cross_balance = -1000001;
    let result = ex
        .size_perp_match(&entry, &maker, 150, |q| {
            assert!(!q.taker);
            Ok(0)
        })
        .unwrap();
    assert_eq!((result.maker, result.fill_lots), (MakerStatus::Capacity, 0));
    maker.user = ctx.user;
    let result = ex
        .size_perp_match(&entry, &maker, 150, |_| panic!("self trade fee"))
        .unwrap();
    assert_eq!(
        (result.maker, result.fill_lots),
        (MakerStatus::SelfTrade, 0)
    );
}

#[test]
fn match_fees_select_role_builder_trial_and_referral_bucket() {
    use exchange::{
        action_dispatch::{
            accounts::AccountState, set_referrer::User, sub_accounts::AccountSettings,
        },
        action_wire::user::orders::Builder,
        perp_match_fees::MatchFees,
        perp_match_size::MatchFeeRequest,
    };
    let (ex, ctx) = state();
    let mut accounts = AccountState::default();
    accounts.sub_accounts.default_rates = [0.00045, 0.0001, 0., 0.];
    let builder = Builder {
        builder: [8; 20],
        fee: 7,
        shares: vec![],
    };
    let query = |accounts: &AccountState, user, taker, b: bool| {
        ex.perp_match_debit(
            MatchFeeRequest {
                asset: PerpAsset(0),
                user,
                taker,
                side: Side::Bid,
                oid: 12,
            },
            MatchFees {
                accounts,
                mode: 0,
                maker: None,
                taker: b.then_some(&builder),
            },
        )
        .unwrap()
    };
    assert_eq!(query(&accounts, ctx.user, true, true), 520_000);
    assert_eq!(query(&accounts, ctx.user, false, true), 100_000);
    assert_eq!(query(&accounts, [0xff; 20], true, true), 70_000);
    accounts.fees.referral_discount = 0.125;
    accounts.referred.insert(
        ctx.user,
        User {
            referrer: Some([7; 20]),
        },
    );
    assert_eq!(query(&accounts, ctx.user, true, false), 393_750);
    accounts.sub_accounts.settings.insert(
        ctx.user,
        AccountSettings {
            rates: [0.00045, 0.0001, 0., 0., 0.5],
            factor: 1.,
            extra: Some((
                std::num::NonZeroU32::new(1).unwrap(),
                [0., 0., 0., 0., 0.0005, 0.0003, 0., 0.],
            )),
        },
    );
    assert_eq!(query(&accounts, ctx.user, false, false), 262_499);
    accounts
        .referrals
        .volume_rows
        .entry(ctx.user)
        .or_default()
        .insert(0, (0x9502f8 + 1) << 8);
    assert_eq!(query(&accounts, ctx.user, true, false), 500_000);
}

#[test]
fn hip3_fee_scale_refuses_negative_or_non_finite_multiplier() {
    use exchange::{
        action_dispatch::accounts::AccountState,
        dex_registry::{
            date_time_display::{Date, Time},
            disabled_record::Timestamp,
            disabled_state_codec::DisabledState,
            registry::Pdi as Slot,
            schema::{Hip3Limits, Hip3Schema, Hip3State},
        },
        perp_match_fees::MatchFees,
        perp_match_size::MatchFeeRequest,
    };
    let (mut ex, ctx) = state();
    let ts = Timestamp {
        date: Date::new(2025, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    ex.dex_registry.get_mut(Slot(0)).unwrap().metadata = DexMetadata::Hip3 {
        limits: Hip3Limits {
            total_oi_cap2: 0,
            oi_sz_cap_per_perp: 0,
            max_transfer_ntl2: 0,
            max_under_initial_margin_transfer_ntl2: 0,
            daily_px_range: std::num::NonZeroU64::MIN,
            max_n_users_with_positions: 0,
        },
        schema: Box::new(Hip3Schema {
            name: "edge".into(),
            full_name: "Edge".into(),
            deployer: [1; 20],
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: Default::default(),
            sub_deployers: Default::default(),
        }),
        state: Hip3State {
            last_settlement_time: ts,
            deploy_time: ts,
            n_reserve_deployments_used: 0,
            disabled_state: DisabledState::Na,
            m: true,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    };
    let mut accounts = AccountState::default();
    accounts.sub_accounts.default_rates = [0.00045, 0.0001, 0., 0.];
    for (multiplier, tag, expected) in [
        (0., 1, Ok(450_000)),
        (1., 1, Ok(900_000)),
        (f64::NAN, 3, Ok(450_000)),
        (-2., 1, Err(OrderError::InvalidLayout)),
        (-2., 0, Err(OrderError::InvalidLayout)),
        (-0.5, 1, Err(OrderError::InvalidLayout)),
        (f64::NAN, 1, Err(OrderError::InvalidLayout)),
        (f64::INFINITY, 1, Err(OrderError::InvalidLayout)),
        (f64::NEG_INFINITY, 1, Err(OrderError::InvalidLayout)),
    ] {
        ex.dex_registry
            .get_mut(Slot(0))
            .unwrap()
            .clearinghouse
            .fee_scales = Some([(PerpAsset(0), (multiplier, tag))].into());
        assert_eq!(
            ex.perp_match_debit(
                MatchFeeRequest {
                    asset: PerpAsset(0),
                    user: ctx.user,
                    taker: true,
                    side: Side::Bid,
                    oid: 12,
                },
                MatchFees {
                    accounts: &accounts,
                    mode: 0,
                    maker: None,
                    taker: None,
                },
            ),
            expected,
            "multiplier {multiplier} tag {tag}"
        );
    }
}

#[test]
fn fill_margin_uses_side_order_and_checks_both_balances_on_a_copy() {
    use exchange::{
        assets::{Px, Sz},
        dex_registry::registry::Pdi,
        funding_settlement_user::Position,
        margin_acceptance::PositionTerms,
        orderbook::tif_name_codec::Tif,
        perp_match_entry::PerpMatchEntry,
        perp_match_fees::MatchFees,
        perp_match_size::{MakerStatus, OrderMatchSize},
        perp_order_ids::PerpBookOrder,
        perp_pretrade::PerpRiskOrder,
    };
    for side in [Side::Bid, Side::Ask] {
        let (mut ex, ctx) = state();
        let asset = PerpAsset(0);
        level(&mut ex, side.opposite(), 50000);
        let mut maker = ex
            .perp_books
            .get(&asset)
            .unwrap()
            .get_order(50000)
            .unwrap()
            .clone();
        maker.sz = Sz(100);
        maker.orig_sz = Sz(100);
        maker.cloid = Some([1; 16]);
        let entry = PerpMatchEntry {
            pending: PerpBookOrder {
                builder: None,
                oid: 456,
                order: PerpRiskOrder {
                    user: ctx.user,
                    asset,
                    lots: 150,
                    price: 50000,
                    side,
                    immediate: false,
                    crosses: true,
                    risk_flag: false,
                    reduce_only: false,
                    tif: Tif::Gtc,
                    timestamp: 0,
                    client_id: Some([2; 16]),
                    bid: 0,
                },
            },
            price: Px(50000),
            requested_lots: 150,
        };
        let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
        house.margin.table_ids = vec![50];
        house
            .margin
            .trade_tiers
            .insert(50, vec![trade_tier(25, Some(10_000_000))]);
        house.oracle_prices[0] = 50_000;
        for user in [maker.user, ctx.user] {
            let account = house.funding.accounts.entry(user).or_default();
            account.cross_balance = 3_000_000;
            account.positions.insert(
                0,
                Position {
                    size: 0,
                    margin_mode: 0,
                    isolated_balance: 0,
                    funding_accumulators: [0; 3],
                },
            );
            house.margin.terms.insert(
                (user, asset),
                PositionTerms {
                    leverage: 10,
                    table_id: 50,
                },
            );
        }
        let fees = MatchFees {
            accounts: &Default::default(),
            mode: 0,
            maker: None,
            taker: None,
        };
        let decision = ex
            .prepare_perp_match(&entry, &maker, 150, fees, ctx.now)
            .unwrap();
        let fill = decision.fill.unwrap();
        assert_eq!(
            (fill.lots, fill.notional, fill.time),
            (100, 5_000_000, ctx.now)
        );
        let i = side.as_u8() as usize;
        assert_eq!(fill.sides[i].user, ctx.user);
        assert_eq!(fill.sides[i].client_id, Some([2; 16]));
        assert_eq!(fill.sides[1 - i].oid, 50000);
        assert_eq!(fill.sides[1 - i].client_id, Some([1; 16]));
        let size = OrderMatchSize {
            maker: MakerStatus::Unchanged,
            taker_error: None,
            taker_lots: 150,
            fill_lots: 100,
        };
        for (maker_cash, taker_cash) in [(-100, -100), (-101, -100), (-100, -101), (-101, -101)] {
            let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
            house
                .funding
                .accounts
                .get_mut(&maker.user)
                .unwrap()
                .cross_balance = maker_cash;
            house
                .funding
                .accounts
                .get_mut(&ctx.user)
                .unwrap()
                .cross_balance = taker_cash;
            let result = ex
                .check_perp_fill(&entry, &maker, size, fees, ctx.now)
                .unwrap();
            assert_eq!(
                result.fill.is_some(),
                maker_cash == -100 && taker_cash == -100
            );
            assert_eq!(result.maker == MakerStatus::Capacity, maker_cash == -101);
            assert_eq!(
                result.taker_error.is_some(),
                maker_cash == -100 && taker_cash == -101
            );
            assert_eq!(
                result.taker_lots,
                if result.taker_error.is_some() { 0 } else { 150 }
            );
            let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
            for (u, cash) in [(maker.user, maker_cash), (ctx.user, taker_cash)] {
                let a = &house.funding.accounts[&u];
                assert_eq!((a.cross_balance, a.positions[&0].size), (cash, 0));
            }
        }
    }
}

#[test]
fn fill_fees_route_stake_and_referral_once_and_count_zero_totals() {
    use exchange::{
        action_dispatch::{
            accounts::AccountState, set_referrer::User, sub_accounts::AccountSettings,
        },
        action_wire::user::orders::Builder,
        fees::PRIVILEGED_OPEN_ORDER_ADDRESSES,
        perp_fill_fees::FillFeeCounters,
        perp_fill_margin::{FillParticipant, PerpFill},
    };
    let (ex, ctx) = state();
    let party = |user, oid| FillParticipant {
        user,
        oid,
        before: 0,
        client_id: None,
        builder: None,
    };
    let mut fill = PerpFill {
        sides: [party(ctx.user, 1), party([9; 20], 2)],
        asset: PerpAsset(0),
        price: 50_000,
        lots: 200,
        notional: 10_000_000,
        time: ctx.now,
        taker_side: Side::Bid,
    };
    let mut accounts = AccountState::default();
    accounts.sub_accounts.default_rates = [0.00045, 0.0001, 0., 0.];
    accounts.fees.discounts = vec![[0.5, 0.125], [1., 0.25]];
    accounts.fees.referral_discount = 0.125;
    accounts.referred.insert(
        ctx.user,
        User {
            referrer: Some([7; 20]),
        },
    );
    for address in [[7; 20], [8; 20]] {
        accounts.sub_accounts.settings.insert(
            address,
            AccountSettings {
                rates: [0., 0., 0., 0., 1.],
                factor: 1.,
                extra: None,
            },
        );
    }
    accounts.sub_accounts.settings.insert(
        ctx.user,
        AccountSettings {
            rates: [0.00045, 0.0001, 0., 0., 0.5],
            factor: 1.,
            extra: Some((
                std::num::NonZeroU32::new(1).unwrap(),
                [0., 0., 0., 0., 0.0005, 0.0003, 0., 0.],
            )),
        },
    );
    let counters = FillFeeCounters {
        aggregate: 40000,
        zero_fee_volume: 15,
    };
    let direct = ex.perp_fill_fees(&fill, &accounts, 0, counters).unwrap();
    let bid = direct.charges[0].unwrap();
    assert_eq!(
        (bid.net, bid.fees.trial, bid.fees.referral),
        (4374, 437, Some(([7; 20], 492)))
    );
    assert_eq!(direct.counters.aggregate, 39071);
    fill.sides[0].builder = Some(Builder {
        builder: [8; 20],
        fee: 10,
        shares: vec![],
    });
    let paid = ex.perp_fill_fees(&fill, &accounts, 0, counters).unwrap();
    let bid = paid.charges[0].unwrap();
    assert_eq!(
        (bid.net, bid.builder_amount, bid.fees.referral),
        (5374, Some(1492), None)
    );
    assert_eq!(paid.counters.aggregate, 38071);
    assert_eq!(paid.distribution, [0, 4445]);
    assert_eq!(paid.distribution, direct.distribution);

    let mut accounts = AccountState::default();
    accounts.sub_accounts.default_rates = [-0.01, 0.01, 0., 0.];
    fill.sides[0].builder = None;
    let rebate = ex.perp_fill_fees(&fill, &accounts, 0, counters).unwrap();
    assert_eq!(rebate.charges.map(|c| c.unwrap().net), [-100000, 100000]);
    assert_eq!(rebate.counters.zero_fee_volume, 10000015);
    fill.sides[0].user = PRIVILEGED_OPEN_ORDER_ADDRESSES[0];
    let exempt = ex
        .perp_fill_fees(&fill, &Default::default(), 0, counters)
        .unwrap();
    assert_eq!(exempt.charges[0], None);
    assert!(exempt.charges[1].is_some());
    assert_eq!(exempt.counters, counters);
    fill.notional += 1;
    assert_eq!(
        ex.perp_fill_fees(&fill, &accounts, 0, counters),
        Err(OrderError::InvalidLayout)
    );
}

#[test]
fn fill_positions_close_both_sides_and_reject_stale_inputs_before_commit() {
    use exchange::{
        action_dispatch::accounts::AccountState,
        dex_registry::registry::Pdi,
        funding_settlement_user::Position,
        margin_acceptance::PositionTerms,
        perp_fill_margin::{FillParticipant, PerpFill},
    };
    let (mut ex, ctx) = state();
    let asset = PerpAsset(0);
    let ask = [9; 20];
    let party = |user, oid, before| FillParticipant {
        user,
        oid,
        before,
        client_id: None,
        builder: None,
    };
    let mut fill = PerpFill {
        sides: [party(ctx.user, 1, -20), party(ask, 2, 20)],
        asset,
        price: 50_000,
        lots: 20,
        notional: 1_000_000,
        time: ctx.now,
        taker_side: Side::Bid,
    };
    let mut accounts = AccountState::default();
    accounts.sub_accounts.default_rates = [0.0003, 0.0001, 0., 0.];
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.oracle_prices[0] = 50000;
    house.margin.table_ids = vec![50];
    house
        .margin
        .trade_tiers
        .insert(50, vec![trade_tier(25, None)]);
    house.funding.active_users = Some([ctx.user, ask].into());
    house.funding.absolute_sizes.insert(0, 800);
    house.order_caps.recent_oi.insert(asset, 123_000_000);
    for user in &fill.sides {
        let account = house.funding.accounts.entry(user.user).or_default();
        account.cross_balance = 3_000_000;
        account.positions.insert(
            0,
            Position {
                size: user.before,
                margin_mode: 0,
                isolated_balance: 0,
                funding_accumulators: [71, 81, 91],
            },
        );
        house.margin.terms.insert(
            (user.user, asset),
            PositionTerms {
                leverage: 10,
                table_id: 50,
            },
        );
    }
    fill.sides[1].before = 19;
    assert_eq!(
        ex.apply_perp_fill_positions(&fill, &accounts, 0),
        Err(OrderError::InvalidLayout)
    );
    let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
    assert_eq!(house.funding.absolute_sizes[&0], 800);
    assert!(house.funding.touched.is_empty());
    for user in [ctx.user, ask] {
        assert_eq!(house.funding.accounts[&user].cross_balance, 3_000_000);
    }
    fill.sides[1].before = 20;
    let result = ex.apply_perp_fill_positions(&fill, &accounts, 0).unwrap();
    assert_eq!(result.fees.distribution, [0, 400]);
    let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
    assert_eq!(house.order_caps.recent_oi[&asset], 121_000_000);
    assert_eq!(house.funding.absolute_sizes[&0], 760);
    assert!(house.funding.active_users.as_ref().unwrap().is_empty());
    for (user, cash) in [(ctx.user, 1_999_700), (ask, 3_999_900)] {
        assert!(house.funding.touched.contains(&user));
        let account = &house.funding.accounts[&user];
        assert_eq!(account.cross_balance, cash);
        assert_eq!(account.positions[&0].size, 0);
        assert_eq!(account.positions[&0].funding_accumulators, [71, 0, 0]);
    }
}

#[test]
fn distribution_credits_the_maker_twice_after_the_position_change() {
    use exchange::{
        action_dispatch::{accounts::AccountState, vault::FeeRoutes},
        dex_registry::registry::Pdi,
        funding_settlement_user::Position,
        margin_acceptance::PositionTerms,
        perp_fill_margin::{FillParticipant, PerpFill},
    };
    let (mut ex, ctx) = state();
    let asset = PerpAsset(0);
    let maker = [9; 20];
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.oracle_prices[0] = 50000;
    house.margin.table_ids = vec![50];
    let mut participant = |user, oid, before| {
        let account = house.funding.accounts.entry(user).or_default();
        account.cross_balance = 3_000_000;
        account.positions.insert(
            0,
            Position {
                size: before,
                margin_mode: 0,
                isolated_balance: 0,
                funding_accumulators: [0; 3],
            },
        );
        house.margin.terms.insert(
            (user, asset),
            PositionTerms {
                leverage: 10,
                table_id: 50,
            },
        );
        FillParticipant {
            user,
            oid,
            before,
            client_id: None,
            builder: None,
        }
    };
    let fill = PerpFill {
        sides: [participant(ctx.user, 1, -20), participant(maker, 2, 20)],
        asset,
        price: 50_000,
        lots: 100,
        notional: 5_000_000,
        time: ctx.now,
        taker_side: Side::Bid,
    };
    let mut accounts = AccountState::default();
    accounts.sub_accounts.default_rates = [0.0003, 0.0001, 0., 0.];
    accounts.vaults.price = Some(1.25);
    accounts.vaults.fee_value = 3901;
    accounts.vaults.aggregate = 10_000;
    assert_eq!(
        ex.settle_perp_fill(&fill, &mut accounts, 0),
        Err(OrderError::InvalidLayout)
    );
    accounts.vaults.fee_routes = Some(FeeRoutes {
        rates: vec![(maker, 0.125), (ctx.user, 0.25)],
        remainder: maker,
    });
    let result = ex.settle_perp_fill(&fill, &mut accounts, 0).unwrap();
    assert_eq!(
        result.distribution.payments,
        [(maker, 249), (ctx.user, 499), (maker, 1251)]
    );
    assert_eq!(accounts.vaults.fee_value, 6399);
    let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
    assert_eq!(house.fill_fee_counters.aggregate, 10_000);
    assert_eq!(house.funding.accounts[&maker].cross_balance, 8_001_000);
    assert_eq!(house.funding.accounts[&ctx.user].cross_balance, -2_001_000);
    assert_eq!(
        ex.perp_fee_distribution(asset, &accounts, [i64::MIN, 0]),
        Err(OrderError::InvalidLayout)
    );
}

#[test]
fn match_head_preserves_fifo_and_records_the_zero_size_before_removal() {
    use exchange::{
        action_dispatch::{accounts::AccountState, vault::FeeRoutes},
        assets::{qtys::RecordingOverflowSink, Px, Sz},
        dex_registry::registry::Pdi,
        orderbook::{tif_name_codec::Tif, InsertOrderRequest, UnboundedRiskOracle},
        perp_fill_size::{MakerOutcome, MatchContext, PerpMatchProgress},
        perp_match_entry::PerpMatchEntry,
        perp_order_ids::PerpBookOrder,
        perp_pretrade::PerpRiskOrder,
    };
    let asset = PerpAsset(0);
    let (mut ex, ctx) = state();
    let mut accounts = AccountState::default();
    accounts.vaults.price = Some(1.);
    accounts.vaults.fee_routes = Some(FeeRoutes {
        rates: vec![],
        remainder: [254; 20],
    });
    let mut sink = RecordingOverflowSink::default();
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.margin.table_ids = vec![50];
    house
        .margin
        .trade_tiers
        .insert(50, vec![trade_tier(25, Some(10_000_000))]);
    house.oracle_prices[0] = 50_000;
    for user in [ctx.user, [9; 20], [10; 20]] {
        house
            .funding
            .accounts
            .entry(user)
            .or_default()
            .cross_balance = 3_000_000;
    }
    for (oid, user, lots) in [(47, [9; 20], 3), (12, [10; 20], 7)] {
        ex.perp_books
            .insert_order(
                asset,
                InsertOrderRequest {
                    builder: None,
                    oid,
                    user,
                    side: Side::Ask,
                    limit_px: Px(50_000),
                    sz: Sz(lots),
                    tif: Tif::Gtc,
                    reduce_only: false,
                    timestamp: 42,
                    cloid: None,
                },
                &mut UnboundedRiskOracle::default(),
                &mut sink,
            )
            .unwrap();
    }
    for lots in [2, 1] {
        let entry = PerpMatchEntry {
            pending: PerpBookOrder {
                builder: None,
                oid: 120 + lots,
                order: PerpRiskOrder {
                    user: ctx.user,
                    asset,
                    lots,
                    price: 51_000,
                    side: Side::Bid,
                    immediate: false,
                    crosses: true,
                    risk_flag: false,
                    reduce_only: false,
                    tif: Tif::Gtc,
                    timestamp: 0,
                    client_id: None,
                    bid: 0,
                },
            },
            price: Px(50_000),
            requested_lots: lots,
        };
        let mut progress = PerpMatchProgress {
            remaining: Sz(lots),
            ..Default::default()
        };
        let step = ex
            .match_perp_head(
                &entry,
                &mut progress,
                MatchContext {
                    accounts: &mut accounts,
                    mode: 0,
                    maker: None,
                    taker: None,
                    time: ctx.now,
                },
                &mut sink,
            )
            .unwrap();
        let (fill, _) = step.fill.unwrap();
        assert_eq!((fill.sides[1].oid, fill.lots), (47, lots));
        assert_eq!((progress.remaining, progress.traded), (Sz(0), Sz(lots)));
        assert_eq!(progress.changes.len(), 1);
        assert_eq!(
            progress.changes[0].prefix[40..48],
            asset.0.to_le_bytes().map(Some)
        );
        let book = ex.perp_books.get(&asset).unwrap();
        assert_eq!(book.last_trade_px(), Some(Px(50_000)));
        assert_eq!(book.total_sz(), Sz(6 + lots));
        assert_eq!(book.get_order(47).unwrap().sz, Sz(lots - 1));
        assert_eq!(book.get_order(12).unwrap().sz, Sz(7));
        if lots == 2 {
            assert!(progress.statuses.is_empty());
        } else {
            assert_eq!(
                progress.statuses,
                [MakerOutcome {
                    user: [9; 20],
                    oid: 47,
                    code: 0
                }]
            );
            let removed = ex.remove_perp_makers(asset, &progress, &mut sink).unwrap();
            assert_eq!(removed.len(), 1);
            assert_eq!((removed[0].order.oid, removed[0].code), (47, 1));
            assert_eq!(removed[0].level_change().prefix[8], Some(3));
            let book = ex.perp_books.get(&asset).unwrap();
            assert_eq!(book.best_order(Side::Ask).unwrap().oid, 12);
            assert_eq!(book.total_sz(), Sz(7));
        }
    }
    assert!(sink.events.is_empty());
}

#[test]
fn sweep_includes_limit_and_checks_band_before_each_new_level() {
    use exchange::{
        action_dispatch::{accounts::AccountState, vault::FeeRoutes},
        assets::{NoopOverflowSink, Px, Sz},
        dex_registry::registry::Pdi,
        orderbook::tif_name_codec::Tif,
        perp_match_entry::{MatchBands, PerpMatchEntry},
        perp_order_ids::PerpBookOrder,
        perp_pretrade::PerpRiskOrder,
        perp_sweep::SweepContext,
    };
    let asset = PerpAsset(0);
    let run = |band: f64, immediate: bool| {
        let (mut ex, ctx) = state();
        let mut accounts = AccountState::default();
        accounts.vaults.price = Some(1.);
        accounts.vaults.fee_routes = Some(FeeRoutes {
            rates: vec![],
            remainder: [254; 20],
        });
        let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
        house.margin.table_ids = vec![50];
        house
            .margin
            .trade_tiers
            .insert(50, vec![trade_tier(25, None)]);
        house.oracle_prices[0] = 50_000;
        house.order_caps.reference_prices.insert(asset, 50_000);
        house.match_bands.insert(
            asset,
            MatchBands {
                normal: Some(band),
                ..Default::default()
            },
        );
        for user in [ctx.user, [0x91; 20]] {
            house
                .funding
                .accounts
                .entry(user)
                .or_default()
                .cross_balance = 3_000_000;
        }
        for px in [52_000, 50_000, 51_000] {
            level(&mut ex, Side::Ask, px);
        }
        let order = PerpRiskOrder {
            user: ctx.user,
            asset,
            lots: 4,
            price: 51_000,
            side: Side::Bid,
            immediate,
            crosses: true,
            risk_flag: false,
            reduce_only: false,
            tif: if immediate { Tif::Ioc } else { Tif::Gtc },
            timestamp: 0,
            client_id: None,
            bid: 0,
        };
        let entry = PerpMatchEntry {
            pending: PerpBookOrder {
                oid: 122,
                order,
                builder: None,
            },
            price: Px(50_000),
            requested_lots: 4,
        };
        ex.sweep_perp_levels(
            entry,
            SweepContext {
                order: &ctx,
                accounts: &mut accounts,
                mode: 0,
                maker_builders: &Default::default(),
                taker_builder: None,
            },
            &mut NoopOverflowSink,
        )
    };
    for immediate in [true, false] {
        let result = run(0.1, immediate).unwrap();
        assert_eq!(result.rest, !immediate);
        assert_eq!(result.progress.remaining, Sz(2));
        assert_eq!(
            result
                .fills
                .iter()
                .map(|(f, _)| f.sides[1].oid)
                .collect::<Vec<_>>(),
            [50_000, 51_000]
        );
    }
    let stopped = run(0.01, false).unwrap();
    assert_eq!(stopped.progress.remaining, Sz(3));
    assert!(!stopped.rest);
    assert_eq!(
        run(-0.01, false),
        Err(OrderError::Market {
            external: 0,
            reason: (1 << 63) | 19
        })
    );
}

#[test]
fn remove_makers_protects_scheduled_peers_and_snapshots_children() {
    use exchange::{
        assets::{NoopOverflowSink, Sz},
        orderbook::{link_peers, OrderRelations},
        perp_fill_size::{MakerOutcome, PerpMatchProgress},
    };
    let (mut ex, _) = state();
    let user = [0x91; 20];
    let asset = PerpAsset(0);
    for oid in 101..=110 {
        level(&mut ex, Side::Ask, oid);
    }
    let book = ex.perp_books.get_mut(&asset).unwrap();
    link_peers(book, &user, 101, 102);
    link_peers(book, &user, 103, 104);
    for (parent, child) in [(104, 105), (104, 106), (105, 107), (108, 109), (109, 110)] {
        book.find_order_mut(&user, parent)
            .unwrap()
            .child_oids
            .push(child);
        book.find_order_mut(&user, child).unwrap().parent_oid = Some(parent);
    }
    let event = |oid, code| MakerOutcome { oid, code, user };
    let progress = PerpMatchProgress {
        statuses: vec![event(101, 2), event(103, 2), event(102, 1), event(108, 2)],
        cancellations: vec![event(106, 10), event(109, 9)],
        ..Default::default()
    };
    let removed = ex
        .remove_perp_makers(asset, &progress, &mut NoopOverflowSink)
        .unwrap();
    assert_eq!(
        removed
            .iter()
            .map(|r| (r.order.oid, r.code))
            .collect::<Vec<_>>(),
        [
            (101, 5),
            (107, 11),
            (105, 11),
            (106, 11),
            (104, 11),
            (103, 5),
            (108, 5),
            (110, 9),
            (109, 9)
        ]
    );
    let book = ex.perp_books.get(&asset).unwrap();
    assert_eq!(book.total_sz(), Sz(1));
    assert_eq!(book.get_order(102).unwrap().peer_oid, None);
    assert_eq!(book.l2_levels(Side::Ask, 10).len(), 1);
}

#[test]
fn remove_makers_rejects_cyclic_child_lists() {
    use exchange::{
        assets::NoopOverflowSink,
        orderbook::OrderRelations,
        perp_fill_size::{MakerOutcome, PerpMatchProgress},
    };
    let (mut ex, _) = state();
    let asset = PerpAsset(0);
    let user = [0x91; 20];
    level(&mut ex, Side::Bid, 500);
    let book = ex.perp_books.get_mut(&asset).unwrap();
    book.find_order_mut(&user, 500)
        .unwrap()
        .child_oids
        .push(500);
    let progress = PerpMatchProgress {
        cancellations: vec![MakerOutcome {
            user,
            oid: 500,
            code: 10,
        }],
        ..Default::default()
    };
    assert_eq!(
        ex.remove_perp_makers(asset, &progress, &mut NoopOverflowSink),
        Err(OrderError::InvalidLayout)
    );
}

#[test]
fn release_rest_uses_original_lots_and_removes_only_empty_entries() {
    use exchange::{
        assets::{NoopOverflowSink, Sz},
        clearinghouse::leverage_aggregate::{Row, User},
        dex_registry::registry::Pdi,
        perp_fill_size::{MakerOutcome, PerpMatchProgress},
    };
    let (mut ex, _) = state();
    let user = [0x91; 20];
    let asset = PerpAsset(0);
    let mut sink = NoopOverflowSink;
    level(&mut ex, Side::Bid, 10_000);
    ex.open_orders.counts.insert(user, 1);
    let book = ex.perp_books.get_mut(&asset).unwrap();
    assert_eq!(
        book.record_resting_fill(10_000, Sz(1), &mut sink),
        Some(Sz(0))
    );
    let rows = PerpMatchProgress {
        statuses: vec![MakerOutcome {
            user,
            oid: 10_000,
            code: 0,
        }],
        ..Default::default()
    };
    let mut removed = ex
        .remove_perp_makers(asset, &rows, &mut sink)
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!((removed.order.orig_sz, removed.order.sz), (Sz(1), Sz(0)));
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.margin.table_ids = vec![50];
    house
        .margin
        .trade_tiers
        .insert(50, vec![trade_tier(10, None)]);
    let saved = Row {
        price: 9000,
        side_values: [10000, 0],
        side_quantities: [1, 0],
        size: 0,
        leverage: 10,
    };
    house.margin.leverage_index.insert(
        user,
        User {
            aggregate: 1000,
            assets: [(0, saved.clone())].into(),
        },
    );
    let mut errors = vec![];
    // A synthetic inconsistent price would underflow only the value.
    removed.order.limit_px.0 += 1;
    ex.release_removed_perp_rest(&removed, false, |e| errors.push(e))
        .unwrap();
    assert_eq!(ex.open_orders.counts[&user], 1);
    let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
    assert_eq!(house.margin.leverage_index[&user].assets[&0], saved);
    removed.order.limit_px.0 -= 1;
    ex.release_removed_perp_rest(&removed, true, |e| errors.push(e))
        .unwrap();
    assert_eq!(ex.open_orders.counts[&user], 0);
    let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
    assert!(!house.margin.leverage_index.contains_key(&user));
    assert!(errors.is_empty());
}

#[test]
fn append_rest_orders_priority_then_fifo_and_keeps_original_size() {
    use exchange::{
        assets::{NoopOverflowSink, Px, Sz},
        orderbook::tif_name_codec::Tif,
        perp_match_entry::PerpMatchEntry,
        perp_order_ids::PerpBookOrder,
        perp_pretrade::PerpRiskOrder,
    };
    let (mut ex, ctx) = state();
    let asset = PerpAsset(0);
    let order = |oid, bid| PerpMatchEntry {
        pending: PerpBookOrder {
            builder: None,
            oid,
            order: PerpRiskOrder {
                user: ctx.user,
                asset,
                lots: 5,
                price: 10_000,
                side: Side::Bid,
                tif: Tif::Alo,
                immediate: false,
                crosses: false,
                risk_flag: false,
                reduce_only: false,
                timestamp: 60_000,
                client_id: Some([oid as u8; 16]),
                bid,
            },
        },
        price: Px(10_000),
        requested_lots: 9,
    };
    let mut sink = NoopOverflowSink;
    for (oid, bid, before) in [
        (23, 0, None),
        (11, 0, None),
        (30, 2, Some(23_u64)),
        (22, 2, Some(30)),
        (10, 5, Some(22)),
    ] {
        let change = ex.append_perp_rest(&order(oid, bid), &mut sink).unwrap();
        assert_eq!(change.prefix[8], Some(u8::from(before.is_some())));
        assert_eq!(
            change.prefix[16..24],
            before.map_or([None; 8], |id| id.to_le_bytes().map(Some))
        );
    }
    assert_eq!(ex.open_orders.counts[&ctx.user], 5);
    let fifo = |ex: &Exchange| {
        let book = ex.perp_books.get(&asset).unwrap();
        std::iter::successors(book.best_order(Side::Bid), |row| {
            book.next_resting_order(row, false)
        })
        .map(|r| r.oid)
        .collect::<Vec<_>>()
    };
    assert_eq!(fifo(&ex), [10, 22, 30, 23, 11]);
    let book = ex.perp_books.get_mut(&asset).unwrap();
    let maker = book.get_order_by_cloid(&ctx.user, [22; 16]).unwrap();
    assert_eq!((maker.sz, maker.orig_sz), (Sz(5), Sz(9)));
    book.cancel_order(&ctx.user, 22, &mut sink).unwrap();
    book.cancel_order(&ctx.user, 23, &mut sink).unwrap();
    ex.append_perp_rest(&order(12, 3), &mut sink).unwrap();
    ex.append_perp_rest(&order(40, 1), &mut sink).unwrap();
    assert_eq!(fifo(&ex), [10, 12, 30, 40, 11]);
}

#[test]
fn execute_perp_limit_rest_match_and_remainder() {
    execute_rest_and_remainder(false);
}

#[test]
fn perp_sweep_uses_live_builders_through_rest_and_reduction() {
    execute_rest_and_remainder(true);
}

fn execute_rest_and_remainder(with_builders: bool) {
    use exchange::{
        action_dispatch::{accounts::AccountState, vault::FeeRoutes},
        action_wire::user::orders::{Builder, BuilderShare},
        assets::{NoopOverflowSink, Sz},
        dex_registry::registry::Pdi,
        perp_order_ids::PerpInsertion,
        perp_pretrade::PerpPretrade,
        perp_remainder::{PerpDisposition, PerpExecutionContext},
        placement::PlacementRequest,
        trading::PreparedOrder,
    };
    let asset = PerpAsset(0);
    for at_limit in [false, true] {
        let (mut ex, mut ctx) = state();
        let maker = [0x91; 20];
        let taker = ctx.user;
        let mut accounts = AccountState::default();
        accounts.vaults.price = Some(1.);
        accounts.vaults.fee_routes = Some(FeeRoutes {
            rates: vec![],
            remainder: [254; 20],
        });
        ex.next_order_id = 100;
        let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
        house.margin.table_ids = vec![50];
        house
            .margin
            .trade_tiers
            .insert(50, vec![trade_tier(25, None)]);
        house.oracle_prices[0] = 50_000;
        house.order_caps.reference_prices.insert(asset, 50_000);
        house.order_caps.reset_interval_ms = std::num::NonZeroU64::new(1000);
        for user in [taker, maker] {
            house
                .funding
                .accounts
                .entry(user)
                .or_default()
                .cross_balance = 100_000_000;
        }
        let paid = Builder {
            builder: [7; 20],
            fee: 13,
            shares: vec![
                BuilderShare {
                    builder: [9; 20],
                    share: 123,
                },
                BuilderShare {
                    builder: [8; 20],
                    share: 456,
                },
            ],
        };
        let zero = Builder {
            builder: [5; 20],
            fee: 0,
            shares: vec![],
        };
        // Stale side data must neither replace a live builder nor invent one.
        let builders = if with_builders {
            [(100, zero.clone()), (101, paid.clone())].into()
        } else {
            Default::default()
        };
        let mut place = |ex: &mut Exchange, user, side, lots, tif| {
            ctx.user = user;
            let order = PreparedOrder {
                asset,
                side,
                price: 50_000,
                lots,
                reduce_only: user == maker && side == Side::Bid,
                order_type: PreparedType::Limit(tif),
                client_id: None,
            };
            let request = PlacementRequest {
                index: 0,
                user,
                order: &order,
                bid: 0,
                builder: match (with_builders, ex.next_order_id) {
                    (true, 100) if !at_limit => Some(&paid),
                    (true, 103) => Some(&paid),
                    (true, 101) => Some(&zero),
                    _ => None,
                },
            };
            let inputs = PerpPretrade {
                context: &ctx,
                priority_alo: false,
                risk_flag: false,
            };
            let result = ex
                .execute_perp_limit(
                    &request,
                    inputs,
                    PerpExecutionContext {
                        accounts: &mut accounts,
                        mode: 0,
                        maker_builders: &builders,
                    },
                    &mut NoopOverflowSink,
                    |e| panic!("{e:?}"),
                )
                .unwrap();
            let PerpInsertion::Ready(outcome) = result else {
                panic!("{result:?}")
            };
            outcome
        };
        let first = place(&mut ex, maker, Side::Ask, 200, 2);
        assert!(first.statuses.is_empty());
        assert!(matches!(first.disposition, PerpDisposition::Resting(_)));
        assert_eq!(first.entry.pending.oid, 100);
        if at_limit {
            ex.open_orders.counts.insert(taker, 100_000);
        }
        let second = place(&mut ex, taker, Side::Bid, 300, 2);
        assert_eq!(second.entry.pending.oid, 101);
        assert_eq!(second.sweep.progress.traded, Sz(200));
        if with_builders {
            let (fill, settled) = &second.sweep.fills[0];
            assert_eq!(fill.sides[0].builder.as_ref(), Some(&zero));
            assert_eq!(fill.sides[1].builder.as_ref(), (!at_limit).then_some(&paid));
            let charges = settled.applied.fees.charges;
            assert_eq!(charges[0].unwrap().builder_amount, Some(0));
            // 0x3c15f4e divides first. The product is just below 1300.
            assert_eq!(
                charges[1].unwrap().builder_amount,
                (!at_limit).then_some(1299)
            );
        }
        assert_eq!(second.removals[0].order.oid, 100);
        let filled = &second.statuses[0];
        assert_eq!((filled.oid, filled.user, filled.status), (100, maker, 1));
        assert_eq!(
            (filled.price, filled.size, filled.original_size),
            (5., 0., 2.)
        );
        assert_eq!(filled.symbol, "ABC");
        assert_eq!(second.statuses.len(), if at_limit { 2 } else { 1 });
        if at_limit {
            let closed = &second.statuses[1];
            assert_eq!(
                (closed.oid, closed.size, closed.original_size),
                (101, 1., 3.)
            );
        }
        let book = ex.perp_books.get(&asset).unwrap();
        assert!(book.best_order(Side::Ask).is_none());
        assert_eq!(ex.open_orders.counts[&maker], 0);
        let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
        for (user, position) in [(maker, -200), (taker, 200)] {
            assert_eq!(house.funding.accounts[&user].positions[&0].size, position);
        }
        assert!(!house.margin.leverage_index.contains_key(&maker));
        if at_limit {
            assert_eq!(
                second.disposition,
                PerpDisposition::Closed { unfilled: Sz(100) }
            );
            assert!(book.best_order(Side::Bid).is_none());
            assert_eq!(ex.open_orders.counts[&taker], 100_000);
            assert!(!house.margin.leverage_index.contains_key(&taker));
            continue;
        }
        assert!(matches!(second.disposition, PerpDisposition::Resting(_)));
        let bid = book.best_order(Side::Bid).unwrap();
        assert_eq!((bid.oid, bid.sz, bid.orig_sz), (101, Sz(100), Sz(300)));
        assert_eq!(ex.open_orders.counts[&taker], 1);
        assert_eq!(
            house.margin.leverage_index[&taker].assets[&0].side_quantities,
            [300, 0]
        );
        let last = place(&mut ex, maker, Side::Ask, 200, 1);
        let [filled, closed] = last.statuses.as_slice() else {
            panic!("expected maker then taker status")
        };
        assert_eq!(
            (
                filled.oid,
                filled.size,
                filled.original_size,
                filled.tif.tag()
            ),
            (101, 0., 3., 2)
        );
        assert_eq!(
            (
                closed.oid,
                closed.size,
                closed.original_size,
                closed.tif.tag()
            ),
            (102, 1., 2., 1)
        );
        assert_eq!(
            last.disposition,
            PerpDisposition::Closed { unfilled: Sz(100) }
        );
        assert_eq!(last.sweep.progress.traded, Sz(100));
        if with_builders {
            let (fill, settled) = &last.sweep.fills[0];
            assert_eq!(fill.sides[0].builder.as_ref(), Some(&zero));
            assert_eq!(fill.sides[1].builder, None);
            let charges = settled.applied.fees.charges;
            assert_eq!(charges[0].unwrap().builder_amount, Some(0));
            assert_eq!(charges[1].unwrap().builder_amount, None);
        }
        assert_eq!(ex.next_order_id, 103);
        for user in [maker, taker] {
            assert_eq!(ex.open_orders.counts[&user], 0);
        }
        assert!(ex
            .perp_books
            .get(&asset)
            .unwrap()
            .best_order(Side::Bid)
            .is_none());
        let both = [maker, taker]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(last.sweep.progress.users.affected, both);
        assert!(last.sweep.progress.users.closed_or_flipped.is_empty());
        // Two 200-lot reductions compete for a 300-lot short. The older
        // order shrinks first, retaining its original reservation.
        let old = place(&mut ex, maker, Side::Bid, 200, 2);
        assert!(old.reduce_changes.is_empty());
        let next = place(&mut ex, maker, Side::Bid, 200, 2);
        assert_eq!(next.reduce_changes.len(), 1);
        assert!(next.removals.is_empty());
        let book = ex.perp_books.get(&asset).unwrap();
        let front = book.best_order(Side::Bid).unwrap();
        assert_eq!(
            (front.oid, front.sz, front.orig_sz),
            (103, Sz(100), Sz(200))
        );
        assert_eq!(book.total_sz(), Sz(300));
        if with_builders {
            assert_eq!(front.builder.as_ref().unwrap().fee, 13);
            assert_eq!(book.get_order(104).unwrap().builder, None);
        }
        let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
        assert_eq!(
            house.margin.leverage_index[&maker].assets[&0].side_quantities,
            [400, 0]
        );
        let resting = place(&mut ex, maker, Side::Bid, 0, 2);
        assert_eq!(
            resting
                .statuses
                .iter()
                .map(|s| (s.oid, s.status, s.size, s.original_size))
                .collect::<Vec<_>>(),
            [(103, 10, 1., 2.), (104, 10, 2., 2.)]
        );
        assert_eq!(ex.open_orders.counts[&maker], 1);
        let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
        assert_eq!(
            house.margin.leverage_index[&maker].assets[&0].side_quantities,
            [300, 0]
        );
        assert_eq!(resting.sweep.progress.users.affected, [maker].into());
        assert!(resting.sweep.progress.users.closed_or_flipped.is_empty());
        assert_eq!(resting.entry.requested_lots, 300);
        // The trigger map is separate from the listed bid. Closing the
        // position cancels a parent and its child, and clears a peer link.
        use exchange::{
            assets::Px,
            orderbook::{tif_name_codec::Tif, InsertOrderRequest, Tpsl, TriggerCondition},
            perp_trigger_cleanup::PerpStoredOrder,
        };
        let stored = ex
            .open_orders
            .perp_stored
            .entry((asset, maker))
            .or_default();
        for (oid, reduce_only, parent_oid, peer_oid, child_oids) in [
            (21, true, None, Some(23), vec![22]),
            (22, false, Some(21), None, vec![]),
            (23, false, None, Some(21), vec![]),
        ] {
            let order = InsertOrderRequest {
                builder: None,
                user: maker,
                oid,
                side: Side::Bid,
                sz: Sz(100),
                limit_px: Px(50_000),
                tif: Tif::Gtc,
                reduce_only,
                timestamp: 4,
                cloid: None,
            };
            stored.insert(
                oid,
                PerpStoredOrder {
                    order,
                    rule: exchange::perp_stored_status::PerpTriggerRule::Fixed {
                        unspecified: false,
                        condition: TriggerCondition {
                            is_market: false,
                            tpsl: Tpsl::Sl,
                            trigger_px: Px(51_000),
                        },
                    },
                    parent_oid,
                    peer_oid,
                    child_oids,
                },
            );
        }
        ex.open_orders.counts.insert(maker, 4);
        let flat = place(&mut ex, taker, Side::Ask, 300, 1);
        assert_eq!(
            flat.stored_removals
                .iter()
                .map(|row| (row.removed.order.oid, row.code))
                .collect::<Vec<_>>(),
            [(22, 10), (21, 10)]
        );
        assert!(flat.stored_removals[1].removed.child_oids.is_empty());
        let events = &flat.stored_statuses;
        assert_eq!(
            events
                .iter()
                .map(|s| (s.oid, s.status, s.description))
                .collect::<Vec<_>>(),
            [(22, 10, "Stop Limit"), (21, 10, "Stop Limit")]
        );
        assert_eq!(events[1].condition.to_string(), "Price above 5.1");
        assert_eq!(events[1].trigger_price, 5.1);
        let stored = &ex.open_orders.perp_stored[&(asset, maker)];
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[&23].peer_oid, None);
        assert_eq!(ex.open_orders.counts[&maker], 1);
        assert_eq!(flat.sweep.progress.users.affected, both);
        assert_eq!(flat.sweep.progress.users.closed_or_flipped, both);
        assert!(flat.statuses[0].unspecified);
        assert_eq!(
            (flat.statuses[0].size, flat.statuses[0].original_size),
            (0., 3.)
        );
        let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
        for user in [maker, taker] {
            assert_eq!(house.funding.accounts[&user].positions[&0].size, 0);
        }
    }
}

#[test]
fn priority_expiry_before_removal_controls_subsequent_insertions() {
    use exchange::{
        assets::{NoopOverflowSink, Px},
        orderbook::tif_name_codec::Tif,
        perp_fill_size::{MakerOutcome, PerpMatchProgress},
        perp_match_entry::PerpMatchEntry,
        perp_order_ids::PerpBookOrder,
        perp_pretrade::PerpRiskOrder,
    };
    let asset = PerpAsset(0);
    for first_bid in [0, 3] {
        for (cancel_ms, expected) in [(999, 103), (1000, 102)] {
            let (mut ex, ctx) = state();
            ex.priority_window_seconds = Some(1.);
            let append = |ex: &mut Exchange, oid, bid, timestamp| {
                let entry = PerpMatchEntry {
                    pending: PerpBookOrder {
                        builder: None,
                        oid,
                        order: PerpRiskOrder {
                            user: ctx.user,
                            asset,
                            lots: 5,
                            price: 10_000,
                            side: Side::Bid,
                            tif: Tif::Alo,
                            immediate: false,
                            crosses: false,
                            risk_flag: false,
                            reduce_only: false,
                            timestamp,
                            client_id: None,
                            bid,
                        },
                    },
                    price: Px(10_000),
                    requested_lots: 5,
                };
                ex.append_perp_rest(&entry, &mut NoopOverflowSink).unwrap()
            };
            append(&mut ex, 101, first_bid, 0);
            append(&mut ex, 102, 9, 500);
            ex.block_time_ms = cancel_ms;
            let progress = PerpMatchProgress {
                statuses: vec![MakerOutcome {
                    user: ctx.user,
                    oid: 101,
                    code: 2,
                }],
                ..Default::default()
            };
            assert_eq!(
                ex.remove_perp_makers(asset, &progress, &mut NoopOverflowSink)
                    .unwrap()
                    .len(),
                1
            );
            let diff = append(&mut ex, 103, 10, 1100);
            let book = ex.perp_books.get(&asset).unwrap();
            assert_eq!(book.best_order(Side::Bid).unwrap().oid, expected);
            assert_eq!(book.order_priority(102), Some(9));
            assert_eq!(diff.prefix[8], Some(u8::from(cancel_ms < 1000)));
        }
    }
}

#[test]
fn execute_perp_batch_keeps_partial_ioc_fills_and_debits_once() {
    run_partial_ioc_batch(false, false, None);
}

#[test]
fn execute_perp_batch_retries_a_capacity_limited_maker_after_funding() {
    run_partial_ioc_batch(true, false, None);
}

#[test]
fn execute_perp_batch_restores_with_the_filled_taker_position() {
    run_partial_ioc_batch(false, true, None);
}

#[test]
fn execute_perp_batch_credits_both_builders_once_after_the_cross() {
    use exchange::action_wire::user::orders::BuilderShare;
    let maker = Builder {
        builder: [6; 20],
        fee: 13,
        shares: vec![
            BuilderShare {
                builder: [8; 20],
                share: 29_000,
            },
            BuilderShare {
                builder: [9; 20],
                share: 33_333,
            },
        ],
    };
    let taker = Builder {
        builder: [7; 20],
        fee: 0,
        shares: vec![],
    };
    let ex = run_partial_ioc_batch(false, false, Some([maker, taker]));
    // 200 lots * 50,000. Binary64 truncates the maker pool to 1,299.
    // A present zero fee still earns trunc(4882 * 0.25) on the bid.
    let expected = [
        (([8; 20], 1), 37_671),
        (([9; 20], 1), 43_299),
        (([6; 20], 1), 48_930),
        (([7; 20], 1), 122_000),
    ];
    assert_eq!(ex.fee_ledger.secondary_credits, expected.into());
    for (key, amount) in expected {
        assert_eq!(ex.fee_ledger.primary_cells[&key].credit, amount);
    }
}

fn run_partial_ioc_batch(retry: bool, wrapped: bool, terms: Option<[Builder; 2]>) -> Exchange {
    use exchange::{
        action_dispatch::{
            account_preparation::Ledgers, selection::HandlerContext, vault::FeeRoutes,
        },
        assets::{NoopOverflowSink, Px, SpotTokenMeta, Token},
        builder_fees::OrderAccounts,
        dex_registry::registry::Pdi,
        perp_fill_priority::PerpBatchContext,
        perp_order_ids::PerpInsertion,
        perp_pretrade::PerpPretrade,
    };
    let (mut ex, mut ctx) = state();
    let asset = PerpAsset(0);
    let maker = [0x91; 20];
    let taker = ctx.user;
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.margin.table_ids = vec![50];
    house
        .margin
        .trade_tiers
        .insert(50, vec![trade_tier(25, None)]);
    house.oracle_prices[0] = 50_000;
    house.order_caps.reference_prices.insert(asset, 50_000);
    house.order_caps.reset_interval_ms = std::num::NonZeroU64::new(1000);
    for user in [maker, taker] {
        house
            .funding
            .accounts
            .entry(user)
            .or_default()
            .cross_balance = 100_000_000;
    }
    ex.next_order_id = 100;
    ex.end_state.special_token = Some(0);
    ex.token_prices.insert(Token(0), 1);
    ex.spot_meta.tokens = vec![SpotTokenMeta {
        sz_decimals: 8,
        wei_decimals: 8,
    }];
    if let Some([ask, bid]) = &terms {
        house.quote_token = Token(1);
        ex.token_prices.insert(Token(1), 1);
        ex.spot_meta.tokens.push(ex.spot_meta.tokens[0]);
        ex.builder_approvals
            .insert(maker, [(ask.builder, ask.fee)].into());
        ex.builder_approvals
            .insert(taker, [(bid.builder, bid.fee)].into());
    }
    let aliases = || AliasTable {
        rows: &[],
        controls: &[],
        buckets: &[],
        seeds: [0; 2],
    };
    let accounts = OrderAccounts {
        aliases: &aliases(),
        perp_users: &[],
        spot_users: &[[8; 20], [9; 20]].into(),
    };
    let mut gate = Admission {
        overrides: Overrides::Tree(&Default::default()),
        aliases: aliases(),
        restricted: &Default::default(),
        selector: &Default::default(),
        state: &mut TradingState::default(),
        accounts: &mut Default::default(),
    };
    gate.accounts
        .staking
        .user_balances
        .insert(taker, 100_000_000);
    gate.accounts.vaults.price = Some(1.);
    gate.accounts.vaults.fee_routes = Some(FeeRoutes {
        rates: vec![],
        remainder: [254; 20],
    });
    if let Some([_, bid]) = &terms {
        use exchange::action_dispatch::sub_accounts::AccountSettings;
        gate.accounts.sub_accounts.default_rates[0] = 1. / 2048.;
        gate.accounts.fees.discounts = vec![[1., 0.25]];
        gate.accounts.sub_accounts.settings.insert(
            bid.builder,
            AccountSettings {
                rates: [0., 0., 0., 0., 1.],
                factor: 1.,
                extra: None,
            },
        );
    }
    let mut book = Ledgers::default();
    if retry || wrapped {
        use exchange::action_dispatch::account_preparation::Dex;
        use exchange::clearinghouse::spot_clearinghouse::SpotTokenSpec;
        book.dexes.push(Dex { index: 0, token: 0 });
        gate.accounts.weight_ledger = Some(node115_quantity_source::Context {
            accounts: [maker, taker]
                .map(|user| {
                    (
                        user,
                        node115_quantity_source::Account {
                            base: 100_000_000,
                            ..Default::default()
                        },
                    )
                })
                .into(),
            reserves: Default::default(),
            oracles: vec![50_000],
            cap: 4,
        });
        let spot = &mut gate.accounts.rewards.spot;
        spot.tokens.push(SpotTokenSpec {
            name: "USD".into(),
            sz_decimals: 8,
            wei_decimals: 8,
        });
    }
    let mut builders = Default::default();
    let mut submit = |ex: &mut Exchange, gate: &mut Admission<'_>, user, grouping, rows| {
        ctx.user = user;
        let class = if retry && user == taker { 3 } else { 0 };
        let handler = HandlerContext {
            transfer_classes: [(maker, class), (taker, if wrapped { 4 } else { 0 })].into(),
            account_limits: Some(exchange::action_dispatch::account_windows::Limits {
                periods_ms: [1_000, 60_000],
                maxima: [8, 8],
            }),
            now: exchange::action_dispatch::set_referrer::Moment::new(719163, 25, 0),
            ..Default::default()
        };
        let batch = Batch {
            first_market: Market::Perp(0),
            rows,
            grouping,
            builder: terms
                .as_ref()
                .map(|pair| pair[usize::from(user == taker)].clone()),
        };
        ex.execute_perp_batch(
            &batch,
            &accounts,
            PerpBatchContext {
                admission: gate,
                handler: &handler,
                book: &mut book,
                maker_builders: &mut builders,
                pretrade: PerpPretrade {
                    context: &ctx,
                    priority_alo: false,
                    risk_flag: false,
                },
            },
            None,
            &mut NoopOverflowSink,
            |e| panic!("{e:?}"),
        )
        .unwrap()
    };
    let mut ask = row(500_000_000, 200_000_000);
    ask[53] = 0;
    let placed = submit(
        &mut ex,
        &mut gate,
        maker,
        Grouping::Na,
        vec![row(490_000_000, 300_000_000), ask],
    );
    assert_eq!(placed.batch.replies[0].as_ref().unwrap().oid, 100);
    assert_eq!(placed.batch.replies[1].as_ref().unwrap().oid, 101);
    assert_eq!(
        ex.perp_books.bbo(&asset),
        (Some(Px(49_000)), Some(Px(50_000)))
    );
    assert!(ex.fee_ledger.secondary_credits.is_empty());
    if retry || wrapped {
        // Move the selected user's collateral to spot between batches.
        let user = if retry { maker } else { taker };
        gate.accounts
            .weight_ledger
            .as_mut()
            .unwrap()
            .accounts
            .get_mut(&user)
            .unwrap()
            .base = 0;
        gate.accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(0)
            .or_default()
            .total = 10_000_000_000;
        ex.dex_registry
            .get_mut(Pdi(0))
            .unwrap()
            .clearinghouse
            .funding
            .accounts
            .get_mut(&user)
            .unwrap()
            .cross_balance = 0;
    }
    let mut ioc = row(500_000_000, 300_000_000);
    ioc[0] = 1;
    ioc[36] = 1;
    ioc[37..53].fill(7);
    let mut second = ioc;
    second[36] = 0;
    let result = submit(
        &mut ex,
        &mut gate,
        taker,
        Grouping::P(1_000_000),
        vec![ioc, second],
    );
    if retry {
        // Sweep, cover the live order reserve, then fund the selected DEX.
        assert_eq!(gate.accounts.windows.moves, 3);
        assert_eq!(gate.accounts.windows.users[&maker].accepted, 0);
        assert_eq!(gate.accounts.rewards.spot.user_states[&maker][&0].total, 0);
    }
    if wrapped || retry {
        let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
        let ledger = gate.accounts.weight_ledger.as_ref().unwrap();
        for (user, size) in [(maker, -200), (taker, 200)] {
            assert_eq!(
                ledger.accounts[&user].base,
                house.funding.accounts[&user].cross_balance
            );
            let positions = &ledger.accounts[&user].positions;
            assert_eq!(positions.len(), 1);
            assert_eq!((positions[0].key, positions[0].size), (0, size));
            assert_eq!(
                ledger.reserves.get(&user).copied(),
                house.margin.leverage_index.get(&user).map(|u| u.aggregate)
            );
        }
        assert_eq!(
            ledger.accounts[&[254; 20]].base,
            house.funding.accounts[&[254; 20]].cross_balance
        );
        assert_eq!(house.funding.accounts[&maker].cross_balance, 110_000_000);
        if wrapped {
            assert_eq!(gate.accounts.windows.users[&taker].accepted, 2);
            assert_eq!(gate.accounts.windows.moves, 7);
            // Mode four marks +200 lots at 50,000 and retains a quarter.
            assert_eq!(ledger.accounts[&taker].base, -7_500_000);
            assert_eq!(node115_quantity_source::quantity(ledger, taker), Ok(0));
            assert!(gate.accounts.rewards.spot.user_states[&taker][&0].total > 9_000_000_000);
        }
    }
    if terms.is_some() {
        let PerpInsertion::Ready(execution) = &result.orders[&0] else {
            panic!()
        };
        let [(_, settled)] = execution.sweep.fills.as_slice() else {
            panic!()
        };
        assert_eq!(
            settled
                .applied
                .fees
                .charges
                .map(|c| c.unwrap().builder_amount),
            [Some(1220), Some(1299)]
        );
        for user in [maker, taker] {
            assert_eq!(ex.fee_ledger.primary_cells[&(user, 1)].extra_credit, 1000);
            assert_eq!(gate.accounts.referrals.volume_rows[&user][&1], 1000);
        }
    } else {
        assert!(ex.fee_ledger.secondary_credits.is_empty());
    }
    let first = result.batch.replies[0].as_ref().unwrap();
    assert_eq!((first.oid, first.client_id), (102, Some([7; 16])));
    let summary = first.fill.unwrap();
    assert_eq!((summary.total_size, summary.average_price), (2., 5.));
    let PerpInsertion::Rejected { error, event, .. } = &result.orders[&1] else {
        panic!("expected empty IOC")
    };
    assert_eq!(result.batch.replies[1], Err(*error));
    assert_eq!((event.oid, event.status), (103, 23));
    assert_eq!(ex.next_order_id, 104);
    assert_eq!(result.batch.priority_total, 10_000_000);
    assert_eq!(ex.priority_totals[&taker].paid, 10_000_000);
    assert_eq!(gate.accounts.staking.user_balances[&taker], 90_000_000);
    assert_eq!(
        (
            ex.placement_counters.attempts,
            ex.placement_counters.successes
        ),
        (4, 3)
    );
    assert_eq!(ex.perp_books.bbo(&asset), (Some(Px(49_000)), None));
    ex
}

#[test]
fn perp_removal_counts_once_before_failed_release() {
    use exchange::{
        assets::{NoopOverflowSink, Px, Sz},
        dex_registry::registry::Pdi,
        orderbook::{
            tif_name_codec::Tif, CancelError, FillEvent, InsertOrderRequest, UnboundedRiskOracle,
        },
        perp_rest_risk::{PerpFillError, RestCancelError},
    };

    for exhaust in [false, true] {
        let (mut ex, ctx) = state();
        let user = ctx.user;
        let asset = PerpAsset(0);
        let mut sink = NoopOverflowSink;
        let order = InsertOrderRequest {
            oid: 11,
            user,
            side: Side::Bid,
            limit_px: Px(10_000),
            sz: Sz(5),
            tif: Tif::Gtc,
            reduce_only: false,
            timestamp: 0,
            cloid: None,
            builder: None,
        };
        ex.perp_books
            .insert_order(asset, order, &mut UnboundedRiskOracle::default(), &mut sink)
            .unwrap();
        // A count above one exposes a double decrement despite saturation.
        ex.open_orders.counts.insert(user, 3);
        let fill = FillEvent {
            maker: user,
            maker_oid: 11,
            taker: [99; 20],
            taker_oid: 12,
            taker_side: Side::Ask,
            px: Px(10_000),
            sz: Sz(2),
        };
        ex.apply_perp_fill(asset, fill, &mut sink, |_| panic!())
            .unwrap();
        assert_eq!(ex.open_orders.counts[&user], 3);

        // #115 calls 0x23f6680 before 0x4487db0. Force the latter's
        // oracle bounds check to fail after the shared book unlink.
        ex.dex_registry
            .get_mut(Pdi(0))
            .unwrap()
            .clearinghouse
            .oracle_prices
            .clear();
        let error = OrderError::MissingOracle(asset);
        if exhaust {
            let last = FillEvent {
                taker_oid: 13,
                sz: Sz(3),
                ..fill
            };
            assert_eq!(
                ex.apply_perp_fill(asset, last, &mut sink, |_| panic!()),
                Err(PerpFillError::AfterUnlink(error))
            );
        } else {
            assert_eq!(
                ex.cancel_perp_rest(asset, &user, 11, &mut sink, |_| panic!()),
                Err(RestCancelError::AfterUnlink(error))
            );
        }
        assert_eq!(ex.open_orders.counts[&user], 2);
        assert_eq!(
            ex.cancel_perp_rest(asset, &user, 11, &mut sink, |_| panic!()),
            Err(RestCancelError::Book(CancelError::NotFound))
        );
        assert_eq!(ex.open_orders.counts[&user], 2);
    }
}

#[test]
fn placement_builder_survives_reservation_partial_fill_and_cancel() {
    use exchange::{
        action_wire::user::orders::{Builder, BuilderShare},
        assets::{NoopOverflowSink, Px, Sz},
        dex_registry::registry::Pdi,
        orderbook::{slab::OrderBuilder, FillEvent},
        perp_order_ids::PerpInsertion,
        perp_pretrade::PerpPretrade,
        perp_rest_risk::TradeLimits,
        placement::PlacementRequest,
        trading::PreparedOrder,
    };
    let (mut ex, ctx) = state();
    let asset = PerpAsset(0);
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
    house.order_caps.reference_prices.insert(asset, 10000);
    house.order_caps.reset_interval_ms = std::num::NonZeroU64::new(1000);
    let order = PreparedOrder {
        asset,
        side: Side::Bid,
        price: 10000,
        lots: 1000,
        reduce_only: false,
        order_type: PreparedType::Limit(2),
        client_id: None,
    };
    let inputs = PerpPretrade {
        context: &ctx,
        priority_alo: false,
        risk_flag: false,
    };
    let mut sink = NoopOverflowSink;
    // #115 0x23f5664 tests the marker, independent of fee and share count.
    for fee in [Some(13), Some(0), None] {
        let expected = fee.map(|fee| OrderBuilder {
            recipient: [7; 20],
            fee,
            shares: if fee == 0 {
                vec![]
            } else {
                vec![([9; 20], 123), ([8; 20], 456)]
            },
        });
        let builder = expected.as_ref().map(|b| Builder {
            builder: b.recipient,
            fee: b.fee,
            shares: b
                .shares
                .iter()
                .map(|&(builder, share)| BuilderShare { builder, share })
                .collect(),
        });
        let request = PlacementRequest {
            index: 0,
            user: ctx.user,
            order: &order,
            bid: 0,
            builder: builder.as_ref(),
        };
        let PerpInsertion::Ready(entry) = ex
            .stage_perp_limit(
                &request,
                inputs,
                |_, _| {
                    Ok(TradeLimits {
                        first: 1000,
                        second: 1000,
                    })
                },
                |_| panic!(),
            )
            .unwrap()
        else {
            panic!("expected rest")
        };
        drop(builder);
        let oid = entry.pending.oid;
        assert_eq!(entry.pending.as_book_request().builder, expected);
        ex.insert_reserved_perp_rest(&entry, &mut sink).unwrap();
        drop(entry);
        let fill = FillEvent {
            maker: ctx.user,
            maker_oid: oid,
            taker: [99; 20],
            taker_oid: 100,
            taker_side: Side::Ask,
            px: Px(10000),
            sz: Sz(300),
        };
        ex.apply_perp_fill(asset, fill, &mut sink, |_| panic!())
            .unwrap();
        let live = ex.perp_books.get(&asset).unwrap().get_order(oid).unwrap();
        assert_eq!(live.sz, Sz(700));
        assert_eq!(live.builder, expected);
        let removed = ex
            .cancel_perp_rest(asset, &ctx.user, oid, &mut sink, |_| panic!())
            .unwrap();
        assert_eq!(removed.builder, expected);
    }
}

#[test]
fn perp_rest_cancel_expires_live_priority_at_block_time() {
    use exchange::{
        assets::{NoopOverflowSink, Px},
        dex_registry::registry::Pdi,
        orderbook::{tif_name_codec::Tif, CancelError},
        perp_match_entry::PerpMatchEntry,
        perp_order_ids::PerpBookOrder,
        perp_pretrade::PerpRiskOrder,
        perp_rest_risk::{RestCancelError, TradeLimits},
    };

    let asset = PerpAsset(0);
    let mut sink = NoopOverflowSink;
    for first_bid in [0, 1] {
        for (now, window, expected) in [
            (1399, Some(0.4), 3),
            (1400, None, 3),
            (1400, Some(0.401), 3),
            (1400, Some(0.4), 2),
        ] {
            let (mut ex, ctx) = state();
            let entry = |oid, bid, timestamp| PerpMatchEntry {
                pending: PerpBookOrder {
                    builder: None,
                    oid,
                    order: PerpRiskOrder {
                        user: ctx.user,
                        asset,
                        lots: 5,
                        price: 10_000,
                        side: Side::Bid,
                        tif: Tif::Alo,
                        immediate: false,
                        crosses: false,
                        risk_flag: false,
                        reduce_only: false,
                        timestamp,
                        client_id: Some([oid as u8; 16]),
                        bid,
                    },
                },
                price: Px(10_000),
                requested_lots: 5,
            };
            ex.priority_window_seconds = Some(0.4);
            for order in [entry(1, first_bid, 1000), entry(2, 5, 1200)] {
                let limits = TradeLimits {
                    first: 5,
                    second: 5,
                };
                ex.reserve_perp_rest(&order, &ctx, limits, |_| panic!())
                    .unwrap();
                ex.append_perp_rest(&order, &mut sink).unwrap();
            }
            ex.begin_block(7, now);
            // Even at equality the wrong owner must not protect order 2.
            // The None case below exposes an unintended refresh here.
            assert_eq!(
                ex.cancel_perp_rest(asset, &[99; 20], 1, &mut sink, |_| panic!()),
                Err(RestCancelError::Book(CancelError::WrongOwner))
            );
            ex.priority_window_seconds = window;
            let removed = ex
                .cancel_perp_rest(asset, &ctx.user, 1, &mut sink, |_| panic!())
                .unwrap();
            assert_eq!(removed.timestamp, 1000);
            assert_eq!(ex.open_orders.counts[&ctx.user], 1);
            let house = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
            let row = &house.margin.leverage_index[&ctx.user].assets[&0];
            assert_eq!(row.side_quantities.iter().sum::<u64>(), 5);

            ex.priority_window_seconds = Some(0.4);
            let diff = ex.append_perp_rest(&entry(3, 9, 1400), &mut sink).unwrap();
            let book = ex.perp_books.get(&asset).unwrap();
            assert!(book.get_order_by_cloid(&ctx.user, [1; 16]).is_none());
            assert_eq!(book.order_priority(2), Some(5));
            let best = book.best_order(Side::Bid).unwrap().oid;
            println!("first_bid={first_bid} now={now} window={window:?} best={best}");
            assert_eq!(best, expected);
            assert_eq!(diff.prefix[8], Some(u8::from(expected == 3)));
        }
    }
}
