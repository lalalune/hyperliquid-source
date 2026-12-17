//! Node #115 fee distributor at 0x4479590.
use exchange::{
    action_dispatch::{accounts::AccountState, vault::FeeRoutes},
    assets::PerpAsset,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::Pdi,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    orchestrator::Exchange,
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
    if std::env::args().nth(1).as_deref() == Some("combined") {
        return combined();
    }
    for line in io::stdin().lock().lines() {
        let [first, second, named, price, count, _start, a, b, c, alias, cash, initial]: [i128;
            12] = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let value = |v: i128| f64::from_bits(v as u64);
        let mut ex = registry();
        let asset = PerpAsset(if named == 0 { 0 } else { 10000 });
        let pdi = Pdi(asset.pdi().0 as usize);
        let slot = ex.dex_registry.get_mut(pdi).unwrap();
        if let DexMetadata::Hip3 { schema, .. } = &mut slot.metadata {
            schema.deployer = [10; 20];
            schema.fee_recipient = (named == 2).then_some([11; 20]);
            slot.clearinghouse.hip3_fee_price = Some(value(price));
        }
        let keys = [10, 11, 12, 13, 14, 15, 254];
        for key in keys {
            slot.clearinghouse
                .funding
                .accounts
                .entry([key; 20])
                .or_default()
                .cross_balance = cash as i64;
        }
        let mut accounts = AccountState::default();
        if named == 0 {
            accounts.vaults.price = Some(value(price));
            accounts.vaults.fee_routes = Some(FeeRoutes {
                rates: [a, b, c]
                    .into_iter()
                    .take(count as usize)
                    .enumerate()
                    .map(|(i, n)| ([if alias == 2 { 12 } else { 12 + i as u8 }; 20], value(n)))
                    .collect(),
                remainder: [if alias == 0 { 15 } else { 12 }; 20],
            });
        }
        accounts.vaults.fee_value = initial as i64;
        let Ok(out) = ex.perp_fee_distribution(asset, &accounts, [first as i64, second as i64])
        else {
            println!("overflow");
            continue;
        };
        let ledger = &mut ex.dex_registry.get_mut(pdi).unwrap().clearinghouse.funding;
        out.credit(ledger);
        let mut row = vec![out.fee_value as u64];
        for key in keys {
            row.extend([
                ledger.accounts[&[key; 20]].cross_balance as u64,
                ledger.touched.contains(&[key; 20]) as u64,
            ]);
        }
        for (key, n) in out.payments {
            assert_eq!(key, [key[0]; 20]);
            row.extend([key[0] as u64, n as u64]);
        }
        println!(
            "{}",
            row.into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
}

fn combined() {
    use exchange::{
        action_wire::user::orders::Builder,
        assets::Side,
        clock::ExchangeTime,
        funding_settlement_user::Position,
        margin_acceptance::PositionTerms,
        perp_fill_margin::{FillParticipant, PerpFill},
    };
    for line in io::stdin().lock().lines() {
        let [scale, side, mode, isolated, builder, maker_fee, lots]: [i64; 7] = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let mut ex = registry();
        let asset = PerpAsset(if scale == 0 { 0 } else { 10000 });
        let pdi = Pdi(asset.pdi().0 as usize);
        let slot = ex.dex_registry.get_mut(pdi).unwrap();
        let maker = std::array::from_fn(|i| i as u8);
        let taker = std::array::from_fn(|i| 1 + i as u8);
        if let DexMetadata::Hip3 { schema, .. } = &mut slot.metadata {
            schema.deployer = maker;
            schema.fee_recipient = (mode != 0).then_some(taker);
        }
        let ch = &mut slot.clearinghouse;
        ch.oracle_prices = vec![50000];
        ch.hip3_fee_price = Some(0.75);
        if scale == 1 {
            ch.fee_scales = Some(Default::default());
        }
        ch.fill_fee_counters.aggregate = 10000;
        ch.funding.absolute_sizes.insert(asset.0, 800);
        ch.order_caps.recent_oi.insert(asset, 123000000);
        let mut sides = [maker, taker]
            .into_iter()
            .enumerate()
            .map(|(i, user)| {
                let before = if i == 0 { 20 } else { -20 };
                let account = ch.funding.accounts.entry(user).or_default();
                account.cross_balance = 3_000_000;
                account.positions.insert(
                    asset.0,
                    Position {
                        margin_mode: ((isolated >> i) & 1) as u8,
                        isolated_balance: 2_000_000,
                        size: before,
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
                FillParticipant {
                    user,
                    before,
                    oid: i as u64,
                    client_id: None,
                    builder: (builder & (1 << i) != 0).then_some(Builder {
                        builder: [0; 20],
                        fee: if i == 0 { 3 } else { 7 },
                        shares: vec![],
                    }),
                }
            })
            .collect::<Vec<_>>();
        if side == 0 {
            sides.reverse();
        }
        let fill = PerpFill {
            sides: sides.try_into().unwrap(),
            asset,
            price: 50000,
            lots: lots as u64,
            notional: 50000 * lots as u64,
            time: ExchangeTime::MAX,
            taker_side: Side::from_raw_byte(side as u8),
        };
        let mut accounts = AccountState::default();
        accounts.sub_accounts.default_rates = [300000. / 1e9, maker_fee as f64 / 1e9, 0., 0.];
        accounts.vaults.fee_routes = Some(FeeRoutes {
            rates: vec![(maker, 0.125), (taker, 0.25)],
            remainder: maker,
        });
        accounts.vaults.aggregate = if scale == 0 { 10000 } else { 42 };
        accounts.vaults.price = Some(1.25);
        accounts.vaults.fee_value = 3901;
        let result = ex
            .settle_perp_fill(&fill, &mut accounts, mode as u8)
            .unwrap();
        let fees = result.applied.fees;
        let ch = &ex.dex_registry.get(pdi).unwrap().clearinghouse;
        assert_eq!(
            accounts.vaults.aggregate,
            if scale == 0 {
                fees.counters.aggregate
            } else {
                42
            }
        );
        let mut row = vec![fill.lots];
        row.extend(fees.charges.map(|c| c.map_or(0, |v| v.net as u64)));
        row.extend(fees.distribution.map(|v| v as u64));
        row.extend([
            ch.fill_fee_counters.aggregate as u64,
            ch.fill_fee_counters.zero_fee_volume,
            ch.funding.absolute_sizes[&asset.0] as u64,
            ch.order_caps.recent_oi[&asset] as u64,
            accounts.vaults.fee_value as u64,
            ch.funding
                .accounts
                .get(&[254; 20])
                .map_or(0, |a| a.cross_balance as u64),
            ch.funding.touched.contains(&[254; 20]) as u64,
            ch.funding.accounts[&maker].cross_balance as u64,
            ch.funding.accounts[&taker].cross_balance as u64,
        ]);
        for (key, n) in result.distribution.payments {
            row.extend([key[0] as u64, n as u64]);
        }
        println!(
            "{}",
            row.into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
}
