//! Offline ledger projection for node #115 0x44875a0.
use exchange::{
    assets::{PerpAsset, Px, Side},
    clearinghouse::leverage_aggregate::{Row, User},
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
    perp_rest_risk::{RestOverflow, TradeLimits},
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
    if std::env::args().nth(1).as_deref() == Some("rejected") {
        return callers();
    }
    let user = std::array::from_fn(|i| i as u8);
    for line in io::stdin().lock().lines() {
        let [key,side,reduce,quantity,requested,price,oracle,first,second,pos,leverage,tier,old_mark,bid,ask,bids,asks,old_pos,old_lev,aggregate,present]:[i128;21]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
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
            requested_lots: requested as u64,
        };
        let mut logs = Vec::new();
        let code = match ex.reserve_perp_rest(
            &entry,
            &context,
            TradeLimits {
                first: first as u64,
                second: second as u64,
            },
            |e| logs.push(e),
        ) {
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

fn callers() {
    use exchange::{
        assets::{PerpAssetMeta, PerpMeta},
        perp_order_ids::PerpInsertion,
        perp_pretrade::PerpPretrade,
        placement::PlacementRequest,
        trading::{PreparedOrder, PreparedType},
    };
    for input in io::stdin().lock().lines() {
        let [asset, side, oid, second]: [u64; 4] = input
            .unwrap()
            .split_whitespace()
            .map(|f| f.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let mut ex = registry();
        ex.next_order_id = oid;
        let asset = PerpAsset(asset);
        let user = [7; 20];
        let pdi = Pdi(asset.pdi().0 as usize);
        let slot = ex.dex_registry.get_mut(pdi).unwrap();
        if let DexMetadata::Hip3 { limits, .. } = &mut slot.metadata {
            limits.total_oi_cap2 = i64::MAX as u64;
            limits.oi_sz_cap_per_perp = i64::MAX as u64;
        }
        let house = &mut slot.clearinghouse;
        house.perp_meta = PerpMeta::new(
            asset.pdi(),
            vec![
                PerpAssetMeta {
                    name: "ABC".into(),
                    sz_decimals: 2,
                    max_leverage: 0
                };
                2
            ],
        );
        house.oracle_prices = vec![50000; 2];
        house.order_caps.reference_prices.insert(asset, 50000);
        house.funding.absolute_sizes.insert(asset.0, 100);
        let order = PreparedOrder {
            asset,
            side: Side::from_raw_byte(side as u8),
            price: 50000,
            lots: 1000,
            client_id: Some(std::array::from_fn(|i| i as u8)),
            reduce_only: false,
            order_type: PreparedType::Limit(2),
        };
        let request = PlacementRequest {
            order: &order,
            bid: 0,
            index: 0,
            user,
            builder: None,
        };
        let now = ExchangeTime::from_words([0xf6401a, 2100, 0]).unwrap();
        let ctx = OrderContext {
            user,
            markets: [(
                asset,
                OrderRisk {
                    first_tier_leverage: None,
                    account_gate: None,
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
        let result = ex
            .stage_perp_limit(
                &request,
                PerpPretrade {
                    context: &ctx,
                    priority_alo: false,
                    risk_flag: false,
                },
                |_, _| Ok(TradeLimits { first: 0, second }),
                |_| panic!("overflow"),
            )
            .unwrap();
        let PerpInsertion::Rejected {
            error: OrderError::Market { reason, .. },
            event,
            ..
        } = result
        else {
            panic!("unexpected {result:?}")
        };
        assert!(ex
            .dex_registry
            .get(pdi)
            .unwrap()
            .clearinghouse
            .margin
            .leverage_index
            .is_empty());
        println!(
            "{reason} {} {} {}",
            ex.next_order_id, event.oid, event.status
        );
    }
}
