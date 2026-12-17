//! Recreate spot input snapshots using actual book inserts and trades.
use exchange::{
    action_dispatch::{
        accounts::AccountState,
        aliases::{AliasRow, AliasTable},
        checks::Market,
        order_batch::Batch,
    },
    action_wire::user::orders::{Builder, Grouping},
    assets::{
        NoopOverflowSink, Pdi, PerpAssetMeta, PerpMeta, Px, Side, SpotAsset, SpotPairMeta,
        SpotTokenMeta, Sz, Token,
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
    trading::{OrderContext, OrderError},
    Address,
};
use std::io::{self, BufRead};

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

fn bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn put(ex: &mut Exchange, asset: SpotAsset, levels: [u64; 3]) {
    let book = ex.spot_orders.book_mut(asset);
    let [bid, ask, last] = levels;
    let mut risk = UnboundedRiskOracle::default();
    for (oid, side, price) in [
        (1, Side::Ask, last),
        (2, Side::Bid, last),
        (3, Side::Bid, bid),
        (4, Side::Ask, ask),
    ] {
        if price == 0 {
            continue;
        }
        book.insert_order(
            InsertOrderRequest {
                oid,
                user: [0x40 + oid as u8; 20],
                side,
                limit_px: Px(price),
                sz: Sz(1),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: None,
            },
            &mut risk,
            &mut NoopOverflowSink,
        )
        .unwrap();
    }
    assert_eq!(book.last_trade_px().map_or(0, |p| p.0), last);
}

fn main() {
    let mut ex = registry();
    let now = ExchangeTime::from_words([0x7fff_d6de, 0, 5]).unwrap();
    for i in 0..2 {
        let ch = &mut ex
            .dex_registry
            .get_mut(exchange::dex_registry::registry::Pdi(i))
            .unwrap()
            .clearinghouse;
        ch.perp_meta = PerpMeta::new(
            Pdi(i as u64),
            vec![PerpAssetMeta {
                name: String::new(),
                sz_decimals: 2,
                max_leverage: 0,
            }],
        );
    }
    ex.spot_meta.universe = vec![
        SpotPairMeta {
            base: Token(1),
            quote: Token(0)
        };
        2
    ];
    ex.token_prices = [(Token(0), 1), (Token(1), 350), (Token(2), 100)].into();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut items = line.split_whitespace();
        let user = bytes(items.next().unwrap());
        let mut next = || items.next().unwrap().parse::<i128>().unwrap();
        let sz_decimals = next() as u8;
        let wei_decimals = next() as u8;
        let quote = next() as u8;
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: quote,
                wei_decimals: quote,
            },
            SpotTokenMeta {
                sz_decimals,
                wei_decimals,
            },
            SpotTokenMeta {
                sz_decimals: 2,
                wei_decimals: 4,
            },
        ];
        let mut state = AccountState::default();
        ex.spot_orders = Default::default();
        if let Ok(v) = u64::try_from(next()) {
            ex.spot_orders.quote_halted.insert(Token(0), v != 0);
        }
        if let Ok(v) = u64::try_from(next()) {
            state.rewards.spot.token_to_max_supply.insert(1, v);
        }
        if next() != 0 {
            state.vaults.rows.insert(user, Default::default());
        }
        if next() != 0 {
            ex.spot_orders.classified.insert(Token(1));
        }
        let levels = [next() as u64, next() as u64, next() as u64];
        put(&mut ex, SpotAsset(0), levels);
        put(&mut ex, SpotAsset(1), levels);
        let context = OrderContext {
            user,
            markets: Default::default(),
            now,
            band: f64::from_bits(next() as u64),
            activation_time: now,
            activation_counter: u64::from(next() == 0),
            account_mode: 0,
            counter: 0,
            base_counter: 0,
        };
        let mode = next();
        let bid = next() as u32;
        let grouping = match mode {
            0 => Grouping::Na,
            1 => Grouping::NormalTpsl,
            2 => Grouping::PositionTpsl,
            3 => Grouping::P(bid),
            _ => unreachable!(),
        };
        let primary = [0x91; 20];
        let builder = u64::try_from(next()).ok().map(|fee| Builder {
            builder: primary,
            fee,
            shares: vec![],
        });
        let approved = next() as u64;
        let alias = next() != 0;
        let owner = if alias { OWNER } else { user };
        let entries = [AliasRow {
            hash: 0,
            key: user,
            target: OWNER,
        }];
        let aliases = AliasTable {
            rows: &entries[..usize::from(alias)],
            controls: &[],
            buckets: &[],
            seeds: [3, 5],
        };
        let accounts = OrderAccounts {
            aliases: &aliases,
            perp_users: &[],
            spot_users: &Default::default(),
        };
        ex.builder_approvals = [(owner, [(primary, approved)].into())].into();
        state.staking.user_balances.insert(owner, next() as u64);
        ex.end_state.special_token = u64::try_from(next()).ok();
        let batch = Batch {
            first_market: Market::Spot(0),
            rows: items.map(bytes).collect(),
            grouping,
            builder,
        };
        let answer = ex.validate_spot_orders(&batch, &context, &accounts, &state);
        let status = answer
            .as_ref()
            .err()
            .map(|e| e.status().unwrap())
            .unwrap_or(0x1a2);
        print!("{status}");
        match answer {
            Ok(rows) => {
                for row in &rows {
                    print!(" ");
                    for byte in row.prepared_row() {
                        print!("{byte:02x}");
                    }
                }
            }
            Err(error) => match error {
                OrderError::Market { external, reason } => print!(" {external} {reason}"),
                OrderError::TradingMode(n) => print!(" {n}"),
                OrderError::Notional { limit_bits } => print!(" {limit_bits}"),
                OrderError::Band { percent_bits } => print!(" {percent_bits}"),
                OrderError::MissingMidpoint { external } => print!(" {external}"),
                OrderError::AssetOutOfRange(a) => print!(" {}", a.0),
                OrderError::UnsupportedSpot(s) => {
                    print!(" ");
                    for b in s.bytes() {
                        print!("{b:02x}");
                    }
                }
                OrderError::Status(_) => (),
                e => panic!("{e:?}"),
            },
        };
        if bid != 0 && matches!(status, 0x1a2 | 0xb8) {
            let rows = batch
                .rows
                .iter()
                .map(|row| ex.prepare_spot_order(row, &context, &state).unwrap())
                .collect::<Vec<_>>();
            print!(" {}", ex.spot_priority_requirement(&rows, bid).unwrap());
        }
        println!();
    }
}
