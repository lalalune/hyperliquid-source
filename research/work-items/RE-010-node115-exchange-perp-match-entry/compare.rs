//! Independent Rust replay of the limit operation through crossing and resting price checks.
use exchange::{
    action_dispatch::schedule_cancel::Volume,
    assets::{NoopOverflowSink, Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, Side, Sz},
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    funding_settlement_user::Position,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest, UnboundedRiskOracle},
    perp_match_entry::MatchBands,
    perp_order_ids::PerpInsertion,
    perp_pretrade::PerpPretrade,
    placement::PlacementRequest,
    trading::{AccountGate, OrderContext, OrderError, OrderRisk, PreparedOrder, PreparedType},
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
        let [key,side,tif,price,lots,reduce,pos,bid,ask,priority,priority_alo,decimals,tag,halted,enabled,mode,flag,seconds,nanos,client,oid,cap,mark,oracle,timed,at,ns,flagged,leverage,normal,primary,secondary,count,perp,spot,other,privileged]:[i128;37]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let mut ex = registry();
        let asset = PerpAsset(key as u64);
        let user = if privileged != 0 {
            exchange::fees::PRIVILEGED_OPEN_ORDER_ADDRESSES[0]
        } else {
            [tag as u8; 20]
        };
        let volume = |v: i128| Volume {
            scaled: v as u64,
            raw: other as u64,
        };
        ex.open_orders.counts.insert(user, count as u64);
        ex.open_orders.volumes.perpetual = vec![[(user, volume(perp))].into()];
        ex.open_orders.volumes.spot.insert(user, volume(spot));
        ex.next_order_id = oid as u64;
        let slot = ex
            .dex_registry
            .get_mut(exchange::dex_registry::registry::Pdi(
                asset.pdi().0 as usize,
            ))
            .unwrap();
        let house = &mut slot.clearinghouse;
        house.oracle_prices = vec![oracle as i64; 2];
        house.order_caps.reference_prices.insert(asset, mark as u64);
        let width = |v: i128| (v >= 0).then_some(v as f64 / 10000.);
        house.match_bands.insert(
            asset,
            MatchBands {
                flagged: flagged != 0,
                timed_price: Some((
                    Px(timed as u64),
                    ExchangeTime::from_words([0xf6401a, at as u32, ns as u32]).unwrap(),
                )),
                normal: width(normal),
                primary: width(primary),
                secondary: width(secondary),
            },
        );
        house.funding.absolute_sizes.insert(asset.0, 100);
        if let DexMetadata::Hip3 { schema, limits, .. } = &mut slot.metadata {
            limits.total_oi_cap2 = if cap == 3 { 1 } else { i64::MAX as u64 };
            limits.oi_sz_cap_per_perp = if cap == 2 { 1 } else { i64::MAX as u64 };
            if cap == 1 {
                schema.asset_to_oi_cap.insert(asset.0, 1);
            }
        } else {
            let state = &mut house.order_caps;
            state.reset_interval_ms = std::num::NonZeroU64::new(1000);
            state
                .override_per_second
                .insert(asset, if cap == 1 { 1 } else { i64::MAX as u64 });
            if cap == 2 {
                state.at_cap.insert(asset);
            }
        }
        house.perp_meta = PerpMeta::new(
            Pdi(asset.pdi().0),
            vec![
                PerpAssetMeta {
                    name: "ABC".into(),
                    sz_decimals: decimals as u8,
                    max_leverage: 0
                };
                2
            ],
        );
        if halted != 0 {
            house.halted_perps.insert(asset);
        }
        house
            .funding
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
        for (s, level) in [(Side::Bid, bid), (Side::Ask, ask)] {
            if level == 0 {
                continue;
            }
            ex.perp_books
                .insert_order(
                    asset,
                    InsertOrderRequest {
                        builder: None,
                        user: [21; 20],
                        oid: level as u64,
                        side: s,
                        limit_px: Px(level as u64),
                        sz: Sz(1),
                        timestamp: 1,
                        tif: Tif::Gtc,
                        reduce_only: false,
                        cloid: None,
                    },
                    &mut UnboundedRiskOracle::default(),
                    &mut NoopOverflowSink,
                )
                .unwrap();
        }
        let gate = AccountGate {
            enabled: enabled != 0 || key < 10000,
            present: true,
            count: 1,
            limit: 1,
        };
        let now = ExchangeTime::from_words([0xf6401a, seconds as u32, nanos as u32]).unwrap();
        let context = OrderContext {
            user,
            markets: [(
                asset,
                OrderRisk {
                    first_tier_leverage: u8::try_from(leverage).ok(),
                    account_gate: Some(gate),
                },
            )]
            .into(),
            band: 0.0,
            account_mode: mode as u8,
            now,
            activation_time: now,
            activation_counter: 0,
            counter: 0,
            base_counter: 0,
        };
        let order = PreparedOrder {
            asset,
            side: Side::from_raw_byte(side as u8),
            lots: lots as u64,
            price: price as u64,
            order_type: PreparedType::Limit(tif as u8),
            reduce_only: reduce != 0,
            client_id: (client != 0).then_some(std::array::from_fn(|i| i as u8)),
        };
        let request = PlacementRequest {
            index: 0,
            user,
            order: &order,
            builder: None,
            bid: priority as u32,
        };
        let inputs = PerpPretrade {
            context: &context,
            priority_alo: priority_alo != 0,
            risk_flag: flag != 0,
        };
        let result = ex.enter_perp_match(&request, inputs).unwrap();
        let next = ex.next_order_id;
        match result {
            PerpInsertion::Ready(entry) => {
                let phase = if entry.pending.order.crosses { 1 } else { 2 };
                println!(
                    "{phase} {} 0 {next} {} 0 {} {}",
                    entry.price.0,
                    entry.pending.oid,
                    entry.pending.order.lots,
                    entry.requested_lots
                );
            }
            PerpInsertion::Rejected {
                error: OrderError::Market { reason, .. },
                event,
                ..
            } => {
                let (phase, value) = match reason ^ (1 << 63) {
                    24 => (0, 0),
                    19 => {
                        let (bid, ask) = ex.perp_books.bbo(&asset);
                        let opp = if order.side == Side::Bid { ask } else { bid };
                        if exchange::orderbook::would_cross(order.side, Px(order.price), opp) {
                            (1, opp.unwrap().0)
                        } else {
                            (2, order.price)
                        }
                    }
                    _ => panic!("{reason:#x}"),
                };
                println!(
                    "{phase} {value} {reason} {next} {} {} 0 0",
                    event.oid, event.status
                );
            }
            _ => panic!("{result:?}"),
        }
    }
}
