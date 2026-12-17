//! Independent logical snapshots for the pre-placement perpetual consumer.
use exchange::{
    assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Side},
    clearinghouse::leverage_aggregate::{Row, User},
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::Pdi as Slot,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    funding_settlement_user::Position,
    margin_acceptance::{PerpSubmissionError, PositionTerms},
    orchestrator::Exchange,
    trading::{PerpOrder, PreparedType},
    Address,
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

fn bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn main() {
    for line in io::stdin().lock().lines().map(Result::unwrap) {
        let mut words = line.split_ascii_whitespace();
        let user: Address = bytes(words.next().unwrap());
        let nums: Vec<i128> = words.map(|x| x.parse().unwrap()).collect();
        let [_, absent, _, touched, count, aggregate] = nums[30..36] else {
            unreachable!()
        };
        let mut ex = registry();
        for d in 0..2 {
            let ch = &mut ex.dex_registry.get_mut(Slot(d)).unwrap().clearinghouse;
            let range = d * 2..d * 2 + 2;
            let names = ["XYZ", "DEF", "alt:Q", "alt:R"];
            ch.perp_meta = PerpMeta::new(
                Pdi(d as u64),
                range
                    .clone()
                    .map(|i| PerpAssetMeta {
                        name: names[i].to_owned(),
                        sz_decimals: 0,
                        max_leverage: 12,
                    })
                    .collect(),
            );
            ch.margin.table_ids = range.clone().map(|i| nums[i] as u32).collect();
            ch.oracle_prices = range.clone().map(|i| nums[i + 4] as i64).collect();
            if touched & (1 << d) != 0 {
                ch.funding.touched.insert(user);
            }
            if touched & 4 != 0 {
                ch.funding.touched.insert([0; 20]);
            }
            if count != 0 {
                ch.margin.leverage_index.insert(
                    user,
                    User {
                        aggregate: aggregate as u64,
                        assets: (0..count as u64)
                            .map(|j| {
                                (
                                    d as u64 * 10000 + j,
                                    Row {
                                        price: 42,
                                        side_values: [4000, 2500],
                                        side_quantities: [40, 50],
                                        size: if j == 0 { 8 } else { -3 },
                                        leverage: 30,
                                    },
                                )
                            })
                            .collect(),
                    },
                );
            }
            if absent & (1 << d) != 0 {
                continue;
            }
            let account = ch.funding.accounts.entry(user).or_default();
            account.cross_balance = nums[8 + d] as i64;
            for i in range {
                let [mode, lev, raw, sz, id] = nums[10 + i * 5..15 + i * 5] else {
                    unreachable!()
                };
                if mode < 0 {
                    continue;
                }
                let key = (d * 10000 + i % 2) as u64;
                account.positions.insert(
                    key,
                    Position {
                        margin_mode: mode as u8,
                        isolated_balance: raw as i64,
                        size: sz as i64,
                        funding_accumulators: [2, 3, 4],
                    },
                );
                ch.funding.absolute_sizes.insert(key, sz.abs() as i64);
                ch.margin.terms.insert(
                    (user, PerpAsset(key)),
                    PositionTerms {
                        leverage: lev as u32,
                        table_id: id as u32,
                    },
                );
            }
        }
        let orders: Vec<_> = nums[36..]
            .chunks_exact(2)
            .map(|pair| PerpOrder {
                lots: 2,
                order_type: PreparedType::Limit(2),
                price: 100,
                asset: PerpAsset(pair[0] as u64),
                side: Side::Bid,
                reduce_only: pair[1] != 0,
                client_id: None,
            })
            .collect();
        match ex.accept_perp_margin_tables(user, &orders) {
            Ok(()) => print!("418 -"),
            Err(e @ PerpSubmissionError::MarginChange { .. }) => {
                print!("{} ", e.status().unwrap());
                let PerpSubmissionError::MarginChange { market } = e else {
                    unreachable!()
                };
                for b in market.as_bytes() {
                    print!("{b:02x}");
                }
            }
            Err(e) => panic!("{e:?}"),
        }
        for d in 0..2 {
            let ch = &ex.dex_registry.get(Slot(d)).unwrap().clearinghouse;
            let account = ch.funding.accounts.get(&user);
            print!(
                " {} {}",
                account.is_some() as u8,
                ch.funding.touched.contains(&user) as u8
            );
            if let Some(index) = ch.margin.leverage_index.get(&user) {
                print!(" {}", index.aggregate);
                for row in index.assets.values() {
                    print!(" {}", row.leverage);
                }
            }
            if let Some(account) = account {
                print!(" {} {}", account.cross_balance, account.positions.len());
                for (&key, pos) in &account.positions {
                    let terms = ch.margin.terms[&(user, PerpAsset(key))];
                    print!(
                        " {key} {} {} {} {} {}",
                        pos.margin_mode,
                        terms.leverage,
                        pos.isolated_balance,
                        pos.size,
                        terms.table_id
                    );
                }
            }
        }
        println!();
    }
}
