//! Replay risk descriptors against reconstructed main and HIP-3 state.
use exchange::{
    assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Side},
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    funding_settlement_user::Position,
    orchestrator::Exchange,
    orderbook::tif_name_codec::Tif,
    perp_caps::CapOverflow,
    perp_pretrade::PerpRiskOrder,
    trading::{OrderContext, OrderError, OrderRisk},
};
use std::{
    io::{self, BufRead},
    num::NonZeroU64,
};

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
        let [hip,side,immediate,crosses,flag,reduce,size,limit,position,mark,oracle,other,total,second,asset_cap,size_cap,all_cap,at_cap,recent,override_cap,interval,leverage,_tree]:[i128;23]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let mut ex = registry();
        let asset = PerpAsset(hip as u64 * 10000);
        let user = std::array::from_fn(|i| i as u8);
        let slot = ex
            .dex_registry
            .get_mut(exchange::dex_registry::registry::Pdi(hip as usize))
            .unwrap();
        let house = &mut slot.clearinghouse;
        house.perp_meta = PerpMeta::new(
            Pdi(hip as u64),
            vec![
                PerpAssetMeta {
                    name: String::new(),
                    sz_decimals: 2,
                    max_leverage: 0
                };
                2
            ],
        );
        house.oracle_prices = vec![oracle as i64, other as i64];
        house.order_caps.reference_prices.insert(asset, mark as u64);
        if let DexMetadata::Hip3 { schema, limits, .. } = &mut slot.metadata {
            limits.total_oi_cap2 = all_cap as u64;
            limits.oi_sz_cap_per_perp = size_cap as u64;
            if asset_cap >= 0 {
                schema
                    .asset_to_oi_cap
                    .insert(asset.0, asset_cap as u64);
            }
        } else {
            let state = &mut house.order_caps;
            state.reset_interval_ms = NonZeroU64::new(interval as u64);
            if at_cap != 0 {
                state.at_cap.insert(asset);
            }
            if recent >= 0 {
                state.recent_oi.insert(asset, recent as i64);
            }
            if override_cap >= 0 {
                state.override_per_second.insert(asset, override_cap as u64);
            }
        }
        for (i, n) in [total, second].into_iter().enumerate() {
            if n >= 0 {
                house
                    .funding
                    .absolute_sizes
                    .insert(asset.0 + i as u64, n as i64);
            }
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
                    size: position as i64,
                    margin_mode: 0,
                    isolated_balance: 0,
                    funding_accumulators: [0; 3],
                },
            );
        let now = ExchangeTime::from_words([0xf6401a, 0, 0]).unwrap();
        let context = OrderContext {
            user,
            markets: [(
                asset,
                OrderRisk {
                    first_tier_leverage: u8::try_from(leverage).ok(),
                    account_gate: None,
                },
            )]
            .into(),
            band: 0.0,
            account_mode: 2,
            now,
            activation_time: now,
            activation_counter: 0,
            counter: 0,
            base_counter: 0,
        };
        let order = PerpRiskOrder {
            asset,
            user,
            lots: size as u64,
            price: limit as u64,
            side: Side::from_raw_byte(side as u8),
            immediate: immediate != 0,
            crosses: crosses != 0,
            risk_flag: flag != 0,
            reduce_only: reduce != 0,
            tif: if immediate != 0 { Tif::Ioc } else { Tif::Gtc },
            timestamp: 0,
            client_id: None,
            bid: 0,
        };
        let mut logs = Vec::new();
        match ex.check_perp_caps(&order, &context, |item| logs.push(item)) {
            Ok(()) => print!("{}", (1u64 << 63) | 27),
            Err(OrderError::Market { reason, external }) => {
                assert_eq!(external, if hip != 0 { 110000 } else { 0 });
                print!("{reason}");
            }
            Err(err) => panic!("{err:?}"),
        }
        for log in logs {
            print!(
                " {}",
                match log {
                    CapOverflow::RecentInterest => 0x648ba50,
                    CapOverflow::AssetSize => 0x648ba08,
                }
            );
        }
        println!();
    }
}
