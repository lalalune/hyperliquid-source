//! Synthetic snapshots for the independently compiled exchange.
use exchange::{
    action_dispatch::{
        accounts::AccountState,
        aliases::{AliasRow, AliasTable},
        checks::Market,
        order_batch::Batch,
    },
    action_wire::user::orders::{Builder, Grouping},
    assets::{
        NoopOverflowSink, Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, Side, SpotTokenMeta, Sz,
        Token,
    },
    builder_fees::OrderAccounts,
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest, UnboundedRiskOracle},
    trading::{OrderContext, OrderError, OrderRisk},
    Address,
};
use std::io::{self, BufRead};

const CHILD: Address = [0x23; 20];
const OWNER: Address = [0x57; 20];
fn registry() -> Exchange {
    let stamp = Timestamp {
        date: Date::new(2024, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    let mut ex = Exchange::new();
    ex.dex_registry
        .register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            Default::default(),
        )
        .unwrap();
    ex.dex_registry
        .register_hip3(
            DexMetadata::Hip3 {
                schema: Box::new(Hip3Schema {
                    name: "orders".into(),
                    full_name: String::new(),
                    deployer: [0; 20],
                    oracle_updater: None,
                    fee_recipient: None,
                    asset_to_oi_cap: Default::default(),
                    sub_deployers: Default::default(),
                }),
                state: Hip3State {
                    last_settlement_time: stamp,
                    deploy_time: stamp,
                    n_reserve_deployments_used: 0,
                    disabled_state: DisabledState::Na,
                    m: true,
                },
                limits: Hip3Limits {
                    total_oi_cap2: 0,
                    oi_sz_cap_per_perp: 0,
                    max_transfer_ntl2: 0,
                    max_under_initial_margin_transfer_ntl2: 0,
                    daily_px_range: std::num::NonZeroU64::MIN,
                    max_n_users_with_positions: 0,
                },
                backstop_liquidator_state: None,
                ss: None,
                df: None,
            },
            Default::default(),
        )
        .unwrap();
    ex
}

fn main() {
    let mut ex = registry();
    let now = ExchangeTime::from_words([0x7fff_d6de, 0, 5]).unwrap();
    let risk = OrderRisk {
        account_gate: None,
        first_tier_leverage: None,
    };
    let context = OrderContext {
        user: CHILD,
        markets: [(PerpAsset(0), risk), (PerpAsset(10000), risk)].into(),
        now,
        band: 0.25,
        account_mode: 0,
        activation_time: now,
        activation_counter: 0,
        counter: 0,
        base_counter: 0,
    };
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut items = line.split_whitespace();
        let mode = items.next().unwrap();
        let mut vals = items.map(|s| s.parse::<i128>().unwrap());
        let mut next = || vals.next().unwrap();
        let bid = next() as u32;
        ex.end_state.special_token = u64::try_from(next()).ok();
        ex.token_prices.clear();
        for i in 0..3 {
            if let Ok(price) = u64::try_from(next()) {
                ex.token_prices.insert(Token(i), price);
            }
        }
        ex.spot_meta.tokens = (0..3)
            .map(|_| SpotTokenMeta {
                sz_decimals: next() as u8,
                wei_decimals: next() as u8,
            })
            .collect();
        for i in 0..2 {
            let ch = &mut ex
                .dex_registry
                .get_mut(exchange::dex_registry::registry::Pdi(i))
                .unwrap()
                .clearinghouse;
            ch.quote_token = Token(next() as u64);
            ch.perp_meta = PerpMeta::new(
                Pdi(i as u64),
                vec![PerpAssetMeta {
                    name: String::new(),
                    sz_decimals: 2,
                    max_leverage: 0,
                }],
            );
            ch.oracle_prices = vec![10000];
        }
        let alias = next() != 0;
        let owner = if alias { OWNER } else { CHILD };
        let builder = next();
        let mut state = AccountState::default();
        if let Ok(balance) = u64::try_from(next()) {
            state.staking.user_balances.insert(owner, balance);
        }
        if let Ok(pending) = u64::try_from(next()) {
            state.staking.pending_withdrawals.insert(owner, pending);
        }
        ex.perp_books = Default::default();
        for i in 0..4 {
            let level = next() as u64;
            if mode == "C" || level == 0 {
                continue;
            }
            let order = InsertOrderRequest {
                oid: 1 + i,
                user: [0x40 + i as u8; 20],
                side: Side::from_raw_byte((i % 2) as u8),
                limit_px: Px(level),
                sz: Sz(1),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: None,
            };
            ex.perp_books
                .insert_order(
                    PerpAsset(i / 2 * 10000),
                    order,
                    &mut UnboundedRiskOracle::default(),
                    &mut NoopOverflowSink,
                )
                .unwrap();
        }
        let tif = next() as u8;
        let mut pairs = Vec::new();
        while let Some(asset) = vals.next() {
            pairs.push((PerpAsset(asset as u64), vals.next().unwrap() as u64));
        }
        if mode == "C" {
            match ex.priority_requirement(&pairs, bid) {
                Ok(n) => println!("418 {n}"),
                Err(e) => println!("{}", e.status().unwrap()),
            }
            continue;
        }
        let aliases = [AliasRow {
            hash: 0,
            key: CHILD,
            target: OWNER,
        }];
        let aliases = AliasTable {
            rows: &aliases[..usize::from(alias)],
            controls: &[],
            buckets: &[],
            seeds: [3, 5],
        };
        let accounts = OrderAccounts {
            aliases: &aliases,
            perp_users: &[],
            spot_users: &Default::default(),
        };
        let primary = [0x91; 20];
        ex.builder_approvals.clear();
        ex.builder_approvals
            .entry(owner)
            .or_default()
            .insert(primary, if builder == 2 { 99 } else { 100 });
        let batch = Batch {
            first_market: Market::Perp(if pairs[0].0 .0 == 0 { 0 } else { 10000 }),
            rows: pairs
                .into_iter()
                .map(|(asset, n)| {
                    let mut input = [0x49; 56];
                    input[0] = tif;
                    input[9] = 2;
                    input[16..24].copy_from_slice(&100_000_000_u64.to_le_bytes());
                    input[24..32].copy_from_slice(&(n * 1_000_000).to_le_bytes());
                    input[32..36].copy_from_slice(&(asset.0 as u32).to_le_bytes());
                    input[36] = 0;
                    input[53] = 1;
                    input[54] = u8::from(n == 0);
                    input
                })
                .collect(),
            grouping: Grouping::P(bid),
            builder: (builder != 0).then_some(Builder {
                builder: primary,
                fee: 100,
                shares: vec![],
            }),
        };
        let reply = ex.validate_perp_orders(&batch, &context, &accounts, &state);
        let status = reply
            .as_ref()
            .err()
            .map(|e| e.status().unwrap())
            .unwrap_or(0x1a2);
        if let Err(OrderError::MissingMidpoint { external }) = reply {
            println!("{status} {external}");
        } else if bid != 0 && matches!(status, 0x1a2 | 0xb8) {
            let costs: Vec<_> = batch
                .rows
                .iter()
                .map(|input| {
                    let row = ex.prepare_perp_order(input, &context).unwrap();
                    (row.asset, ex.perp_priority_cost(&row).unwrap())
                })
                .collect();
            println!("{status} {}", ex.priority_requirement(&costs, bid).unwrap());
        } else {
            println!("{status}");
        }
    }
}
