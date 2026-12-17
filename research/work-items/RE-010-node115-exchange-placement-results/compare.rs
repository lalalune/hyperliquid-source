//! Compare collectors using logical fill rows and controlled callback results.
use exchange::{
    assets::{
        Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Side, SpotAsset, SpotMeta, SpotPairMeta,
        SpotTokenMeta, Token,
    },
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::Pdi as Slot,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    orchestrator::Exchange,
    placement::{Placement, PlacementAsset, PlacementFill, PlacementGroup},
    trading::{PreparedOrder, PreparedType},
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

fn collect<A: PlacementAsset>(
    ex: &mut Exchange,
    mut fields: std::str::SplitAsciiWhitespace<'_>,
    asset: fn(u64) -> A,
) {
    let mut read = || fields.next().unwrap().parse::<u64>().unwrap();
    let bid = read() as u32;
    let n = read() as usize;
    let mut rows = Vec::new();
    let mut placements = Vec::new();
    let mut extra = Vec::new();
    for i in 0..n {
        let key = fields.next().unwrap().parse().unwrap();
        let status = fields.next().unwrap().parse::<u16>().unwrap();
        let oid = fields.next().unwrap().parse().unwrap();
        let id = fields.next().unwrap();
        let client_id = (id != "-").then(|| bytes(id));
        let mut read = || fields.next().unwrap().parse::<u64>().unwrap();
        rows.push(PreparedOrder {
            asset: asset(key),
            lots: 7,
            price: 300,
            order_type: PreparedType::Limit(read() as u8),
            side: Side::from_raw_byte((i % 2) as u8),
            reduce_only: false,
            client_id,
        });
        let check_resting_priority = read() == 1;
        extra.push(read());
        let mut fills = Vec::new();
        for _ in 0..read() {
            let key = read();
            let lots = read();
            let notional = read();
            let second_side = read() != 0;
            let priority = std::array::from_fn(|_| (read() == 1).then_some(read()));
            fills.push(PlacementFill {
                asset: asset(key),
                lots,
                notional,
                priority,
                second_side,
            });
        }
        placements.push(if status == 0x1a2 {
            Ok(Placement {
                oid,
                client_id,
                check_resting_priority,
                fills,
            })
        } else {
            Err((status, [0x30 + i as u8; 110]))
        });
    }
    assert!(fields.next().is_none());
    let mut placements = placements.into_iter();
    let mut calls = Vec::new();
    let result = ex
        .collect_placements(
            PlacementGroup {
                rows: &rows,
                user: std::array::from_fn(|i| i as u8),
                builder: None,
                bid,
            },
            |_, _| placements.next().unwrap(),
            |_, request, _| {
                calls.push((request.index, request.is_alo() as u8));
                extra[request.index]
            },
        )
        .unwrap();
    print!("{} {}", result.priority_total, calls.len());
    for (index, alo) in calls {
        print!(" {index} {alo}");
    }
    for reply in result.replies {
        match reply {
            Err((status, data)) => {
                print!(" {status} ");
                for v in data {
                    print!("{v:02x}");
                }
            }
            Ok(reply) => {
                print!(
                    " 418 {} {:02x}",
                    reply.fill.is_none() as u8,
                    reply.client_id.is_some() as u8
                );
                for v in reply.client_id.unwrap_or_default() {
                    print!("{v:02x}");
                }
                if let Some(fill) = reply.fill {
                    print!(
                        " {} {}",
                        fill.total_size.to_bits(),
                        fill.average_price.to_bits()
                    );
                }
                print!(" {}", reply.oid);
            }
        }
    }
    println!();
}

fn main() {
    let perp = std::env::args().nth(1).unwrap() == "perp";
    let mut ex = registry();
    for line in io::stdin().lock().lines().map(Result::unwrap) {
        let mut fields = line.split_ascii_whitespace();
        let d = fields.next().unwrap().parse::<u8>().unwrap();
        let quote = fields.next().unwrap().parse::<u8>().unwrap();
        if perp {
            for i in 0..2 {
                ex.dex_registry
                    .get_mut(Slot(i))
                    .unwrap()
                    .clearinghouse
                    .perp_meta = PerpMeta::new(
                    Pdi(i as u64),
                    [d, 6 - d]
                        .into_iter()
                        .map(|sz_decimals| PerpAssetMeta {
                            name: String::new(),
                            sz_decimals,
                            max_leverage: 1,
                        })
                        .collect(),
                );
            }
            collect(&mut ex, fields, PerpAsset);
        } else {
            ex.spot_meta = SpotMeta::new(
                [0, 1]
                    .into_iter()
                    .map(|k| SpotPairMeta {
                        base: Token(k),
                        quote: Token(2),
                    })
                    .collect(),
                [d, quote - d, 0]
                    .into_iter()
                    .map(|sz_decimals| SpotTokenMeta {
                        sz_decimals,
                        wei_decimals: quote,
                    })
                    .collect(),
            );
            collect(&mut ex, fields, SpotAsset);
        }
    }
}
