//! Offline ledger projection for node #115 0x447fe90.
use exchange::{
    assets::Px,
    assets::{PerpAsset, Side},
    clearinghouse::leverage_aggregate::{Row, User},
    clearinghouse::margin_user_state::MarginTier,
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::Pdi,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    funding_settlement_user::Position,
    margin_acceptance::PositionTerms,
    orchestrator::Exchange,
    orderbook::tif_name_codec::Tif,
    perp_match_entry::PerpMatchEntry,
    perp_order_ids::PerpBookOrder,
    perp_pretrade::PerpRiskOrder,
    perp_trade_limits::{TradeKind, TradeRequest, TradeTier},
    trading::{OrderContext, OrderError, OrderRisk},
};
use std::io::{self, BufRead};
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
    for line in io::stdin().lock().lines() {
        let [key,side,kind,reduce,quantity,price,oracle,pos,leverage,isolated,raw,cash,tier,cap,tier2,threshold,cap2,deduction,old_mark,bid,ask,bids,asks,old_pos,old_lev,aggregate,present,fee,extra,stale,peer,privileged,max_lev]:[i128;33]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let user = if privileged == 0 {
            std::array::from_fn(|i| i as u8)
        } else {
            exchange::fees::PRIVILEGED_OPEN_ORDER_ADDRESSES[0]
        };
        let mut ex = registry();
        let asset = PerpAsset(key as u64);
        let pdi = Pdi(asset.pdi().0 as usize);
        let ch = &mut ex.dex_registry.get_mut(pdi).unwrap().clearinghouse;
        ch.oracle_prices = vec![oracle as i64; 2];
        if leverage >= 0 {
            ch.funding
                .accounts
                .entry(user)
                .or_default()
                .positions
                .insert(
                    asset.0,
                    Position {
                        size: pos as i64,
                        margin_mode: isolated as u8,
                        isolated_balance: raw as i64,
                        funding_accumulators: [0; 3],
                    },
                );
            ch.margin.terms.insert(
                (user, asset),
                PositionTerms {
                    leverage: leverage as u32,
                    table_id: 50 + stale as u32,
                },
            );
        } else if leverage == -1 {
            ch.funding.accounts.entry(user).or_default();
        }
        if present >= 0 {
            let mut state = User {
                assets: Default::default(),
                aggregate: aggregate as u64,
            };
            if present > 0 {
                state.assets.insert(
                    asset.0,
                    Row {
                        price: old_mark as u64,
                        side_values: [bid as u64, ask as u64],
                        side_quantities: [bids as u64, asks as u64],
                        size: old_pos as i64,
                        leverage: old_lev as u32,
                    },
                );
            }
            ch.margin.leverage_index.insert(user, state);
        }
        ch.oracle_prices[asset.local_index() as usize ^ 1] = 10000;
        ch.match_bands.entry(asset).or_default().flagged = isolated != 0;
        ch.margin.table_ids = vec![50; 2];
        ch.margin.max_cross_leverage = max_lev as u8;
        let row = |lower_bound: i128,
                   max_leverage: i128,
                   maintenance_deduction: i128,
                   cap: i128| TradeTier {
            margin: MarginTier {
                lower_bound: lower_bound as u64,
                max_leverage: max_leverage as u8,
                maintenance_deduction: maintenance_deduction as u64,
            },
            cap: u64::try_from(cap).ok(),
        };
        let mut tiers = vec![row(0, tier, 0, cap)];
        if tier2 > 0 {
            tiers.push(row(threshold, tier2, deduction, cap2))
        }
        ch.margin.trade_tiers.insert(50, tiers);
        ch.margin
            .trade_tiers
            .insert(51, vec![row(0, 7, 0, 2500000)]);
        if let Some(account) = ch.funding.accounts.get_mut(&user) {
            account.cross_balance = cash as i64;
            if peer != 0 {
                account.positions.insert(
                    asset.0 ^ 1,
                    Position {
                        size: peer as i64,
                        margin_mode: 0,
                        isolated_balance: 0,
                        funding_accumulators: [0; 3],
                    },
                );
                ch.margin.terms.insert(
                    (user, PerpAsset(asset.0 ^ 1)),
                    PositionTerms {
                        leverage: 8,
                        table_id: 50,
                    },
                );
            }
        }
        let limits = ex
            .perp_trade_limits(TradeRequest {
                user,
                asset,
                side: Side::from_raw_byte(side as u8),
                price: price as u64,
                kind: if kind == 0 {
                    TradeKind::Match
                } else {
                    TradeKind::Resting {
                        lots: quantity as u64,
                        reduce_only: reduce != 0,
                    }
                },
                fee_rate: f64::from_bits(fee as u64),
                extra_balance: (extra != 0).then_some(extra as i64),
            })
            .unwrap();
        if std::env::args().nth(1).as_deref() != Some("combined") {
            println!("{} {}", limits.first, limits.second);
            continue;
        }
        let now = ExchangeTime::MAX;
        let context = OrderContext {
            user,
            markets: [(
                asset,
                OrderRisk {
                    account_gate: None,
                    first_tier_leverage: u8::try_from(tier).ok(),
                },
            )]
            .into(),
            band: 0.,
            account_mode: 2,
            now,
            activation_time: now,
            counter: 0,
            base_counter: 0,
            activation_counter: 0,
        };
        let order = PerpRiskOrder {
            asset,
            user,
            lots: quantity as u64,
            price: price as u64,
            side: Side::from_raw_byte(side as u8),
            immediate: false,
            crosses: false,
            risk_flag: false,
            reduce_only: reduce != 0,
            tif: Tif::Gtc,
            timestamp: 0,
            client_id: None,
            bid: 0,
        };
        let entry = PerpMatchEntry {
            pending: PerpBookOrder { oid: 123, order, builder: None },
            price: Px(price as u64),
            requested_lots: quantity as u64,
        };

        let code = match ex.reserve_perp_rest(&entry, &context, limits, |_| {}) {
            Ok(()) => (1u64 << 63) | 27,
            Err(OrderError::Market { reason, .. }) => reason,
            Err(e) => panic!("{e:?}"),
        };
        let index = &ex
            .dex_registry
            .get(pdi)
            .unwrap()
            .clearinghouse
            .margin
            .leverage_index;
        let holder = index.get(&user);
        let value = holder.map_or(0, |u| u.aggregate);
        let active = holder.and_then(|u| u.assets.get(&asset.0));
        print!("{code} {} {value} {}", index.len(), active.is_some() as u8);
        if let Some(row) = active {
            print!(
                " {} {} {} {} {} {} {}",
                row.price,
                row.side_values[0],
                row.side_values[1],
                row.side_quantities[0],
                row.side_quantities[1],
                row.size as u64,
                row.leverage
            );
        } else {
            print!(" 0 0 0 0 0 0 0");
        }
        println!();
    }
}
