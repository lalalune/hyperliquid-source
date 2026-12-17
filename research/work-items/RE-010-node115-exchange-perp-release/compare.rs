//! Offline ledger projection for node #115 0x23ce3e0.
use exchange::{
    assets::Sz,
    assets::{PerpAsset, Px, Side},
    clearinghouse::leverage_aggregate::{Row, User},
    clearinghouse::margin_user_state::MarginTier,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::Pdi,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    funding_settlement_user::Position,
    margin_acceptance::PositionTerms,
    orchestrator::Exchange,
    orderbook::OrderRecord,
    perp_removal::PerpRemoval,
    perp_rest_risk::RestOverflow,
    perp_trade_limits::TradeTier,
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
                reset_recent_oi_bucket_guard: vec![],
                assets_at_open_interest_cap: vec![],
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
                    daily_px_range: 0,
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
    let user = std::array::from_fn(|i| i as u8);
    for line in io::stdin().lock().lines() {
        let [key,side,quantity,requested,price,oracle,pos,leverage,tier,old_mark,bid,ask,bids,asks,old_pos,old_lev,aggregate,present,opened,listed,reduce]:[i128;21]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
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
                        margin_mode: 0,
                        isolated_balance: 0,
                        funding_accumulators: [0; 3],
                    },
                );
            ch.margin.terms.insert(
                (user, asset),
                PositionTerms {
                    leverage: leverage as u32,
                    table_id: 50,
                },
            );
        } else if leverage == -1 {
            ch.funding.accounts.entry(user).or_default();
        }
        if present >= 0 {
            let mut state = User {
                assets: Default::default(),
                aggregate: 0,
            };
            if present > 0 {
                state.aggregate = aggregate as u64;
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
        ch.margin.table_ids = vec![50, 50];
        if tier >= 0 {
            ch.margin.trade_tiers.insert(
                50,
                vec![TradeTier {
                    margin: MarginTier {
                        lower_bound: 0,
                        max_leverage: tier as u8,
                        maintenance_deduction: 0,
                    },
                    cap: None,
                }],
            );
        }
        ex.open_orders.counts.insert(user, opened as u64);
        let removed = PerpRemoval {
            asset,
            code: 5,
            order: OrderRecord {
                oid: 123,
                user,
                side: Side::from_raw_byte(side as u8),
                limit_px: Px(price as u64),
                sz: Sz(quantity as u64),
                orig_sz: Sz(requested as u64),
                reduce_only: reduce != 0,
                timestamp: 0,
                cloid: None,
                prev: None,
                next: None,
                parent_oid: None,
                peer_oid: None,
                child_oids: Vec::new(),
            },
        };
        let mut logs = vec![];
        ex.release_perp_rest(&removed, listed != 0, |e| logs.push(e))
            .unwrap();
        let code = ex.open_orders.counts[&user];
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
        for entry in logs {
            let v = match entry {
                RestOverflow::Value => 0x648ba50,
                RestOverflow::Quantity => 0x648ba08,
                RestOverflow::Aggregate => 0x648ba68,
            };
            print!(" {v}");
        }
        println!();
    }
}
