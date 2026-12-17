//! Independent Rust replay of the limit operation through risk admission.
use exchange::{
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
        let [key,side,tif,price,lots,reduce,pos,bid,ask,priority,priority_alo,decimals,tag,halted,enabled,mode,flag,seconds,nanos,client]:[i128;20]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let mut ex = registry();
        let asset = PerpAsset(key as u64);
        let user = [tag as u8; 20];
        let house = &mut ex
            .dex_registry
            .get_mut(exchange::dex_registry::registry::Pdi(
                asset.pdi().0 as usize,
            ))
            .unwrap()
            .clearinghouse;
        house.perp_meta = PerpMeta::new(
            Pdi(asset.pdi().0),
            vec![
                PerpAssetMeta {
                    name: String::new(),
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
            enabled: enabled != 0,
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
                    first_tier_leverage: None,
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
        let result = ex.check_perp_limit(&request, inputs);
        let external = if key < 10000 {
            key as u32
        } else {
            key as u32 + 100000
        };
        let (stamp, prio, t, id) = match result {
            Ok(v) => {
                assert_eq!(v.user, user);
                print!(
                    "0 {} {} {} {} {} {} {} {}",
                    v.asset.0,
                    v.lots,
                    v.price,
                    v.side.as_u8(),
                    v.immediate as u8,
                    v.crosses as u8,
                    v.risk_flag as u8,
                    v.reduce_only as u8
                );
                (v.timestamp, v.bid, v.tif.tag(), v.client_id)
            }
            Err(err) => {
                let (ext, reason, a, b) = match err {
                    OrderError::PostOnlyCross {
                        external,
                        bid_bits,
                        ask_bits,
                    } => (external, (1u64 << 63) | 6, bid_bits, ask_bits),
                    OrderError::PerpMinimum {
                        external,
                        limit_bits,
                    } => (external, (1u64 << 63) | 1, limit_bits, 0),
                    OrderError::Market { external, reason } => (external, reason, 0, 0),
                    _ => panic!("{err:?}"),
                };
                assert_eq!(external, ext);
                assert_eq!(err.status(), Some(0xc8));
                print!("{reason} {a} {b}");
                (now.unix_millis(), request.bid, tif as u8, order.client_id)
            }
        };
        println!(
            " {stamp} {} {prio} {t} {} {}",
            (prio != 0) as u8,
            id.is_some() as u8,
            id.map_or(0, u128::from_le_bytes)
        );
    }
}
