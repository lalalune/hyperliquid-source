//! Single placement, with a controlled engine result and a live post-placement book.
use exchange::{
    assets::{NoopOverflowSink, PerpAsset, Px, Side, SpotAsset, SpotPairMeta, Sz, Token},
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, Book, InsertOrderRequest, UnboundedRiskOracle},
    placement::{Placement, PlacementRequest},
    placement_gate::{PlacementCounters, PlacementEvent, PlacementMarket, PlacementObserver},
    trading::{OrderError, PreparedOrder, PreparedType},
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

fn display(error: OrderError) -> [u64; 2] {
    let value = match error {
        OrderError::AssetOutOfRange(a) => a.0,
        OrderError::SpotAssetOutOfRange(a) => a.0,
        OrderError::Notional { limit_bits } => limit_bits,
        other => panic!("{other:?}"),
    };
    [u64::from(error.status().unwrap()), value]
}

fn check<A: PlacementMarket>(
    ex: &mut Exchange,
    words: &[u64],
    asset: A,
    book: impl FnOnce(&mut Exchange) -> &mut Book,
) {
    let [_, _, attempts, successes, status, side, lots, price, bid, ask, observer]: [u64; 11] =
        words[..11].try_into().unwrap();
    ex.placement_counters = PlacementCounters {
        attempts,
        successes,
    };
    let user = std::array::from_fn(|i| i as u8);
    let order = PreparedOrder {
        asset,
        price,
        lots,
        side: Side::from_raw_byte(side as u8),
        client_id: None,
        order_type: PreparedType::Limit(2),
        reduce_only: false,
    };
    let request = PlacementRequest {
        user,
        order: &order,
        index: 9,
        builder: None,
        bid: 11,
    };
    let mut calls = Vec::new();
    let mut event = Vec::new();
    let mut record = |e: PlacementEvent| {
        assert_eq!(e.user, user);
        match e.result {
            Err(error) => event.extend(display(error)),
            Ok(m) => event.extend([
                m.side as u64,
                u64::from(m.relative_midpoint.is_some()),
                m.notional.to_bits(),
                m.relative_midpoint.map(f64::to_bits).unwrap_or(0),
            ]),
        }
    };
    let output = ex.place_one(
        &request,
        (observer != 0).then_some(&mut record as &mut PlacementObserver<'_>),
        |ex, r| {
            assert_eq!(r.index, 9);
            calls.extend([
                ex.placement_counters.attempts,
                ex.placement_counters.successes,
            ]);
            match status {
                0x64 => return Err(OrderError::AssetOutOfRange(PerpAsset(11))),
                0x6c => return Err(OrderError::Notional { limit_bits: 11 }),
                0x1a2 => {}
                _ => unreachable!(),
            }
            let book = book(ex);
            for (i, px) in [bid, ask].into_iter().enumerate() {
                if px == 0 {
                    continue;
                }
                book.insert_order(
                    InsertOrderRequest {
                        oid: 1 + i as u64,
                        user: [10 + i as u8; 20],
                        side: Side::from_raw_byte(i as u8),
                        limit_px: Px(px),
                        sz: Sz(1),
                        tif: Tif::Gtc,
                        reduce_only: false,
                        timestamp: 0,
                        cloid: None,
                    },
                    &mut UnboundedRiskOracle::default(),
                    &mut NoopOverflowSink,
                )
                .unwrap();
            }
            Ok(Placement {
                oid: 77,
                client_id: None,
                check_resting_priority: false,
                fills: Vec::new(),
            })
        },
    );
    let [tag, payload] = match output {
        Ok(placement) => [0x1a2, placement.oid],
        Err(error) => display(error),
    };
    print!(
        "{} {} {tag} {payload} {}",
        ex.placement_counters.attempts,
        ex.placement_counters.successes,
        calls.len() / 2
    );
    for word in calls.into_iter().chain(event) {
        print!(" {word}");
    }
    println!();
}

fn main() {
    let perp = std::env::args().nth(1).unwrap() == "perp";
    for line in io::stdin().lock().lines() {
        let words: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let mut ex = registry();
        let key = words[0];
        if perp {
            let asset = PerpAsset(key);
            check(&mut ex, &words, asset, |e| {
                e.perp_books.entry_or_default(asset)
            });
        } else {
            let asset = SpotAsset(key);
            ex.spot_meta.universe = (0..4)
                .map(|i| SpotPairMeta {
                    base: Token(i + 1),
                    quote: Token(if i == key { words[1] } else { 0 }),
                })
                .collect();
            ex.spot_orders.placement_pairs = words[11..].iter().copied().map(SpotAsset).collect();
            check(&mut ex, &words, asset, |e| e.spot_orders.book_mut(asset));
        }
    }
}
