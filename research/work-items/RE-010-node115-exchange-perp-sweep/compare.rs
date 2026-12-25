//! Ordered multi-level perpetual sweep on Linux #115.
use exchange::{
    action_dispatch::{accounts::AccountState, vault::FeeRoutes},
    assets::{NoopOverflowSink, PerpAsset, Px, Side, Sz},
    clearinghouse::margin_user_state::MarginTier,
    clock::ExchangeTime,
    dex_registry::{registry::Pdi, schema::DexMetadata},
    funding_settlement_user::Position,
    margin_acceptance::PositionTerms,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest, UnboundedRiskOracle},
    perp_match_entry::{MatchBands, PerpMatchEntry},
    perp_order_ids::PerpBookOrder,
    perp_pretrade::PerpRiskOrder,
    perp_sweep::SweepContext,
    perp_trade_limits::TradeTier,
    trading::{OrderContext, OrderError},
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let [side,depth,limit,band,lots,self_mask,reduce_mask,cash,balance,immediate,position,other]:[i64;12]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let maker = std::array::from_fn(|i| i as u8);
        let taker = std::array::from_fn(|i| 1 + i as u8);
        let now = ExchangeTime::MAX;
        let ctx = OrderContext {
            user: taker,
            markets: Default::default(),
            band: 0.25,
            account_mode: 2,
            now,
            activation_time: now,
            activation_counter: 1,
            counter: 1,
            base_counter: 0,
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
        let asset = PerpAsset(0);
        let ch = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
        ch.oracle_prices = vec![50000];
        ch.order_caps.reference_prices.insert(asset, 50000);
        ch.match_bands.insert(
            asset,
            MatchBands {
                normal: Some((band as f64 - 0.5) * 0.02),
                ..Default::default()
            },
        );
        ch.margin.table_ids = vec![50];
        ch.margin.trade_tiers.insert(
            50,
            vec![TradeTier {
                margin: MarginTier {
                    lower_bound: 0,
                    max_leverage: 25,
                    maintenance_deduction: 0,
                },
                cap: None,
            }],
        );
        ch.funding
            .absolute_sizes
            .insert(0, position.abs() + other.abs());
        for (user, size, value) in [(maker, position, cash), (taker, other, balance)] {
            let account = ch.funding.accounts.entry(user).or_default();
            account.cross_balance = value;
            account.positions.insert(
                0,
                Position {
                    size,
                    margin_mode: 0,
                    isolated_balance: 2000000,
                    funding_accumulators: [0; 3],
                },
            );
            ch.margin.terms.insert(
                (user, asset),
                PositionTerms {
                    leverage: 10,
                    table_id: 50,
                },
            );
        }
        let price = |n: i64| Px((50000 + (1 - 2 * side) * 1000 * (n / 2)) as u64);
        let side = Side::from_raw_byte(side as u8);
        let mut accounts = AccountState::default();
        accounts.vaults.price = Some(1.);
        accounts.vaults.fee_routes = Some(FeeRoutes {
            rates: vec![],
            remainder: [254; 20],
        });
        let book = ex.perp_books.entry_or_default(asset);
        for i in 0..2 * depth {
            book.insert_order(
                InsertOrderRequest {
                    builder: None,
                    oid: 111 - i as u64,
                    user: if self_mask & (1 << i) != 0 {
                        taker
                    } else {
                        maker
                    },
                    side: side.opposite(),
                    limit_px: price(i),
                    sz: Sz(10 + 10 * (i as u64 % 2)),
                    tif: Tif::Gtc,
                    reduce_only: reduce_mask & (1 << i) != 0,
                    timestamp: 0,
                    cloid: None,
                },
                &mut UnboundedRiskOracle::default(),
                &mut NoopOverflowSink,
            )
            .unwrap();
        }
        let immediate = immediate != 0;
        let order = PerpRiskOrder {
            asset,
            user: taker,
            lots: lots as u64,
            price: limit as u64,
            side,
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
            pending: PerpBookOrder { oid: 456, order, builder: None },
            price: price(0),
            requested_lots: lots as u64,
        };
        let out = ex.sweep_perp_levels(
            entry,
            SweepContext {
                order: &ctx,
                accounts: &mut accounts,
                mode: 0,
                maker_builders: &Default::default(),
                taker_builder: None,
            },
            &mut NoopOverflowSink,
        );
        let result = match out {
            Ok(s) => s,
            Err(OrderError::Market { reason, .. }) => {
                println!("{reason}");
                continue;
            }
            e => panic!("{e:?}"),
        };
        let p = result.progress;
        let book = ex.perp_books.get(&asset).unwrap();
        let ledger = &ex.dex_registry.get(Pdi(0)).unwrap().clearinghouse.funding;
        let mut row = vec![
            0,
            result.rest as u64,
            p.remaining.0,
            p.traded.0,
            book.last_trade_px().map_or(0, |p| p.0),
            book.total_sz().0,
            result.fills.len() as u64,
        ];
        for user in [maker, taker] {
            let account = &ledger.accounts[&user];
            row.extend([
                account.cross_balance as u64,
                account.positions[&0].size as u64,
            ]);
        }
        for i in 0..2 * depth {
            row.push(book.get_order(111 - i as u64).unwrap().sz.0);
        }
        for rows in [p.statuses, p.cancellations] {
            row.push(rows.len() as u64);
            for item in rows {
                row.extend([item.oid, item.code as u64]);
            }
        }
        println!(
            "{}",
            row.into_iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
}
