//! Offline perpetual fills through 0x44859a0.
use exchange::{
    action_dispatch::accounts::AccountState,
    action_wire::user::orders::Builder,
    assets::{PerpAsset, Side},
    assets::{Px, Sz},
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
    orderbook::{tif_name_codec::Tif, OrderRecord},
    perp_match_entry::PerpMatchEntry,
    perp_match_fees::MatchFees,
    perp_match_size::{MakerStatus, OrderMatchSize},
    perp_order_ids::PerpBookOrder,
    perp_pretrade::PerpRiskOrder,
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
    let users = [
        std::array::from_fn(|i| i as u8),
        std::array::from_fn(|i| i as u8 + 1),
        exchange::fees::PRIVILEGED_OPEN_ORDER_ADDRESSES[0],
        exchange::fees::PRIVILEGED_OPEN_ORDER_ADDRESSES[1],
    ];
    for line in io::stdin().lock().lines() {
        let [key,side,maker,taker,lots,remaining,reduce,price,oracle,position,other,cash,balance,leverage,cap,maker_fee,taker_fee,mode,builder,scale,supplied,tags,maker_id,taker_id,isolated,maker_raw,taker_raw,absolute,notional,missing,aggregate,old_size,old_leverage]:[i128;33]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let mut ex = registry();
        let asset = PerpAsset(key as u64);
        let side = Side::from_raw_byte(side as u8);
        let price = Px(price as u64);
        let maker = users[maker as usize];
        let taker = users[taker as usize];
        let ch = &mut ex
            .dex_registry
            .get_mut(Pdi(asset.pdi().0 as usize))
            .unwrap()
            .clearinghouse;
        ch.oracle_prices = vec![oracle as i64; 2];
        ch.margin.table_ids = vec![50; 2];
        ch.margin.trade_tiers.insert(
            50,
            vec![TradeTier {
                margin: MarginTier {
                    lower_bound: 0,
                    max_leverage: 25,
                    maintenance_deduction: 0,
                },
                cap: u64::try_from(cap).ok(),
            }],
        );
        for (user, pos, value, mode, raw) in [
            (maker, position, cash, isolated & 1, maker_raw),
            (taker, other, balance, isolated >> 1, taker_raw),
        ] {
            let account = ch.funding.accounts.entry(user).or_default();
            account.cross_balance = value as i64;
            if (missing & (if user == maker { 1 } else { 2 })) != 0 {
                ch.match_bands.insert(
                    asset,
                    exchange::perp_match_entry::MatchBands {
                        flagged: mode == 1,
                        ..Default::default()
                    },
                );
                continue;
            }
            account.positions.insert(
                asset.0,
                Position {
                    size: pos as i64,
                    margin_mode: mode as u8,
                    isolated_balance: raw as i64,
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
        }
        let order = PerpRiskOrder {
            asset,
            user: taker,
            lots: remaining as u64,
            price: price.0,
            side,
            immediate: false,
            crosses: true,
            risk_flag: false,
            reduce_only: false,
            tif: Tif::Gtc,
            timestamp: 0,
            client_id: (tags & 2 != 0).then(|| std::array::from_fn(|i| 16 + i as u8)),
            bid: 0,
        };
        let entry = PerpMatchEntry {
            pending: PerpBookOrder {
                builder: None,
                oid: taker_id as u64,
                order,
            },
            price,
            requested_lots: remaining as u64,
        };
        let maker = OrderRecord {
            tif: None,
            builder: None,
            oid: maker_id as u64,
            user: maker,
            side: side.opposite(),
            limit_px: price,
            sz: Sz(lots as u64),
            orig_sz: Sz(lots as u64),
            reduce_only: reduce != 0,
            timestamp: 0,
            cloid: (tags & 1 != 0).then(|| std::array::from_fn(|i| i as u8)),
            prev: None,
            next: None,
            peer_oid: None,
            parent_oid: None,
            child_oids: vec![],
        };
        if scale == 1 {
            ch.fee_scales = Some(Default::default());
        }
        let mut accounts = AccountState::default();
        accounts.sub_accounts.default_rates =
            [taker_fee as f64 / 1e9, maker_fee as f64 / 1e9, 0., 0.];
        let m = Builder {
            builder: [0; 20],
            fee: 3,
            shares: vec![],
        };
        let t = Builder {
            builder: [0; 20],
            fee: 7,
            shares: vec![],
        };
        let fees = MatchFees {
            accounts: &accounts,
            mode: mode as u8,
            maker: (builder & 1 != 0).then_some(&m),
            taker: (builder & 2 != 0).then_some(&t),
        };
        let time = ExchangeTime::from_words([0x7fffd6de, 523, 71000]).unwrap();
        let out = if supplied != 0 {
            ex.check_perp_fill(
                &entry,
                &maker,
                OrderMatchSize {
                    maker: MakerStatus::Unchanged,
                    taker_error: None,
                    taker_lots: remaining as u64,
                    fill_lots: lots.min(remaining) as u64,
                },
                fees,
                time,
            )
        } else {
            ex.prepare_perp_match(&entry, &maker, remaining as u64, fees, time)
        }
        .unwrap();
        let Some(fill) = out.fill else {
            println!("-");
            continue;
        };
        let ch = &mut ex
            .dex_registry
            .get_mut(Pdi(asset.pdi().0 as usize))
            .unwrap()
            .clearinghouse;
        ch.funding.active_users = Some(Default::default());
        ch.funding.absolute_sizes.insert(asset.0, absolute as i64);
        ch.order_caps.recent_oi.insert(asset, notional as i64);
        for (i, user) in [maker.user, taker].into_iter().enumerate() {
            let account = ch.funding.accounts.get_mut(&user).unwrap();
            if let Some(p) = account.positions.get_mut(&asset.0) {
                p.funding_accumulators = [71 + i as i64, 81 + i as i64, 91 + i as i64];
                if p.size != 0 {
                    ch.funding.active_users.as_mut().unwrap().insert(user);
                }
            }
            let row = Row {
                price: 48000,
                side_values: [10203040, 4000123],
                side_quantities: [175, 80],
                size: old_size as i64 * (1 - 2 * i as i64),
                leverage: old_leverage as u32,
            };
            ch.margin.leverage_index.insert(
                user,
                User {
                    assets: [(asset.0, row)].into(),
                    aggregate: aggregate as u64,
                },
            );
        }
        let result = ex
            .apply_perp_fill_positions(&fill, &accounts, mode as u8)
            .unwrap();
        let fees = result.fees;
        let ch = &ex
            .dex_registry
            .get(Pdi(asset.pdi().0 as usize))
            .unwrap()
            .clearinghouse;
        let mut row = vec![fill.lots];
        row.extend(fees.charges.map(|c| c.map_or(0, |v| v.net as u64)));
        row.extend(fees.distribution.map(|v| v as u64));
        row.extend([
            ch.fill_fee_counters.aggregate as u64,
            ch.fill_fee_counters.zero_fee_volume,
            ch.funding.absolute_sizes[&asset.0] as u64,
            ch.order_caps.recent_oi[&asset] as u64,
        ]);
        let mut row = row.into_iter().map(|v| v.to_string()).collect::<Vec<_>>();
        for (user, old) in [(maker.user, position), (taker, other)] {
            let a = &ch.funding.accounts[&user];
            let p = &a.positions[&asset.0];
            let terms = &ch.margin.terms[&(user, asset)];
            let index = &ch.margin.leverage_index[&user];
            let r = &index.assets[&asset.0];
            row.extend(
                [
                    a.cross_balance as u64,
                    a.positions.values().filter(|p| p.size != 0).count() as u64,
                    ch.funding.active_users.as_ref().unwrap().contains(&user) as u64,
                    ch.funding.touched.contains(&user) as u64,
                ]
                .map(|v| v.to_string()),
            );
            row.push(if p.size == old as i64 {
                "-".into()
            } else {
                (p.size as u64).to_string()
            });
            row.extend(
                [
                    index.aggregate,
                    r.size as u64,
                    r.leverage as u64,
                    (terms.leverage as u64) << 32 | p.margin_mode as u64,
                ]
                .map(|v| v.to_string()),
            );
            row.push(if p.margin_mode == 0 {
                "-".into()
            } else {
                (p.isolated_balance as u64).to_string()
            });
            row.push((p.size as u64).to_string());
            row.extend(p.funding_accumulators.map(|v| (v as u64).to_string()));
            row.push(terms.table_id.to_string());
        }
        println!("{}", row.join(" "));
    }
}
