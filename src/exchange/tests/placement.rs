//! Node #115 ordinary and priority result collection, RE-010.
use exchange::{
    assets::{
        MetaError, NoopOverflowSink, PerpAsset, PerpAssetMeta, Px, Side, SpotAsset, SpotPairMeta,
        SpotTokenMeta, Sz, Token,
    },
    dex_registry::schema::DexMetadata,
    orchestrator::{Exchange, PerpDexClearinghouse},
    orderbook::{tif_name_codec::Tif, InsertOrderRequest, UnboundedRiskOracle},
    placement::{FillSummary, Placement, PlacementAsset, PlacementFill, PlacementGroup},
    trading::{OrderError, PerpOrder, PreparedType},
};

fn exchange() -> Exchange {
    let mut ex = Exchange::new();
    let mut ch = PerpDexClearinghouse::default();
    ch.perp_meta.universe.push(PerpAssetMeta {
        name: "XYZ".into(),
        sz_decimals: 2,
        max_leverage: 20,
    });
    ex.dex_registry
        .register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            ch,
        )
        .unwrap();
    ex
}

fn order() -> PerpOrder {
    PerpOrder {
        asset: PerpAsset(0),
        price: 15,
        lots: 5,
        order_type: PreparedType::Limit(2),
        side: Side::Bid,
        reduce_only: false,
        client_id: Some([0x35; 16]),
    }
}

fn fill<A>(asset: A, lots: u64, notional: u64) -> PlacementFill<A> {
    PlacementFill {
        asset,
        lots,
        notional,
        priority: [None; 2],
        second_side: false,
    }
}

#[test]
fn placement_real_book_multiple_prices_and_remainder() {
    let mut ex = exchange();
    let mut risk = UnboundedRiskOracle::default();
    let request = InsertOrderRequest {
        oid: 70,
        user: [10; 20],
        side: Side::Ask,
        limit_px: Px(10),
        sz: Sz(2),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: 100,
        cloid: None,
        builder: None,
    };
    for (oid, price) in [(70, 10), (71, 13)] {
        ex.perp_books
            .insert_order(
                PerpAsset(0),
                InsertOrderRequest {
                    oid,
                    limit_px: Px(price),
                    ..request.clone()
                },
                &mut risk,
                &mut NoopOverflowSink,
            )
            .unwrap();
    }
    let batch = ex
        .collect_placements(
            PlacementGroup {
                user: [1; 20],
                rows: &[order()],
                builder: None,
                bid: 0,
            },
            |ex, r| {
                let row = r.order;
                let result = ex
                    .perp_books
                    .insert_order(
                        row.asset,
                        InsertOrderRequest {
                            oid: 72,
                            user: r.user,
                            side: row.side,
                            limit_px: Px(row.price),
                            sz: Sz(row.lots),
                            tif: Tif::Gtc,
                            reduce_only: row.reduce_only,
                            timestamp: 101,
                            cloid: row.client_id,
                            builder: None,
                        },
                        &mut risk,
                        &mut NoopOverflowSink,
                    )
                    .unwrap();
                assert_eq!(result.fills.len(), 2);
                Ok::<_, ()>(Placement {
                    oid: 72,
                    client_id: row.client_id,
                    check_resting_priority: true,
                    fills: result
                        .fills
                        .iter()
                        .map(|f| fill(row.asset, f.sz.0, f.px.0 * f.sz.0))
                        .collect(),
                })
            },
            |_, _, _| panic!("no bid"),
        )
        .unwrap();
    let reply = batch.replies[0].unwrap();
    assert_eq!(reply.oid, 72);
    assert_eq!(reply.client_id, order().client_id);
    // 46 / 4 truncates to 11 before price conversion.
    assert_eq!(
        reply.fill,
        Some(FillSummary {
            total_size: 0.04,
            average_price: 0.0011
        })
    );
    assert_eq!(ex.perp_books.bbo(&PerpAsset(0)).0, Some(Px(15)));
}

#[test]
fn placement_priority_runs_after_success_only_and_saturates() {
    let mut ex = exchange();
    let alo = PerpOrder {
        order_type: PreparedType::Limit(0),
        ..order()
    };
    let mut calls = Vec::new();
    let batch = ex
        .collect_placements(
            PlacementGroup {
                user: [0; 20],
                rows: &[order(), order(), alo],
                builder: None,
                bid: 8,
            },
            |_, r| {
                if r.index == 1 {
                    return Err(0x52);
                }
                Ok(Placement {
                    oid: r.index as u64,
                    client_id: None,
                    check_resting_priority: true,
                    fills: vec![PlacementFill {
                        priority: [Some(u64::MAX), Some(8)],
                        second_side: true,
                        ..fill(r.order.asset, 0, 0)
                    }],
                })
            },
            |_, r, oid| {
                calls.push((oid, r.is_alo()));
                if oid == 0 {
                    1
                } else {
                    u64::MAX - 16
                }
            },
        )
        .unwrap();
    assert_eq!(calls, [(0, false), (2, true)]);
    assert_eq!(batch.priority_total, u64::MAX);
    assert_eq!(batch.replies[1], Err(0x52));
    assert_eq!(batch.replies[2].unwrap().fill, None);
}

#[test]
fn placement_key_mismatch_and_bounds_have_distinct_outcomes() {
    let ex = exchange();
    let a = PerpAsset(0);
    let b = PerpAsset(10000);
    assert_eq!(
        a.summarize(&ex, &[fill(a, 1, 10), fill(b, 1, 11)]),
        Ok(None)
    );
    assert!(matches!(
        a.summarize(&ex, &[fill(b, 1, 11)]),
        Err(OrderError::Metadata(MetaError::PdiMismatch { .. }))
    ));
    assert_eq!(a.summarize(&ex, &[fill(a, 9, 8)]), Ok(None));
    let hi = fill(a, u64::MAX, u64::MAX);
    assert_eq!(
        a.summarize(&ex, &[hi, hi]).unwrap().unwrap().average_price,
        0.0001
    );
}

#[test]
fn placement_spot_uses_pair_decimals_and_checks_underflow() {
    let mut ex = Exchange::new();
    ex.spot_meta.universe.push(SpotPairMeta {
        base: Token(1),
        quote: Token(0),
    });
    ex.spot_meta.tokens = vec![
        SpotTokenMeta {
            sz_decimals: 3,
            wei_decimals: 8,
        },
        SpotTokenMeta {
            sz_decimals: 1,
            wei_decimals: 5,
        },
    ];
    let a = SpotAsset(0);
    assert_eq!(
        a.summarize(&ex, &[fill(a, 3, 40)]),
        Ok(Some(FillSummary {
            total_size: 0.3,
            average_price: 13.0 / 1e7
        }))
    );
    assert_eq!(SpotAsset(5).summarize(&ex, &[]), Ok(None));
    ex.spot_meta.tokens[0].wei_decimals = 0;
    assert!(matches!(
        a.summarize(&ex, &[fill(a, 3, 40)]),
        Err(OrderError::Metadata(MetaError::SpotDecimalUnderflow { .. }))
    ));
}

#[test]
fn resting_priority_reads_remaining_size_and_checks_the_live_owner() {
    let mut ex = exchange();
    let mut risk = UnboundedRiskOracle::default();
    let asset = PerpAsset(0);
    let req = InsertOrderRequest {
        oid: 7,
        user: [0x44; 20],
        side: Side::Ask,
        limit_px: Px(10),
        sz: Sz(2),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: 100,
        cloid: None,
        builder: None,
    };
    ex.perp_books
        .insert_order(asset, req.clone(), &mut risk, &mut NoopOverflowSink)
        .unwrap();
    ex.end_state.special_token = Some(0);
    ex.spot_meta.tokens.push(SpotTokenMeta {
        sz_decimals: 8,
        wei_decimals: 8,
    });
    let result = ex
        .collect_book_placements(
            PlacementGroup {
                user: [1; 20],
                rows: &[order()],
                builder: None,
                bid: 100_000_000,
            },
            |ex, r| {
                let row = r.order;
                let outcome = ex
                    .perp_books
                    .insert_order(
                        asset,
                        InsertOrderRequest {
                            oid: 8,
                            user: r.user,
                            side: row.side,
                            limit_px: Px(row.price),
                            sz: Sz(row.lots),
                            timestamp: 102,
                            ..req.clone()
                        },
                        &mut risk,
                        &mut NoopOverflowSink,
                    )
                    .unwrap();
                let mut fills = vec![];
                for trade in outcome.fills {
                    fills.push(PlacementFill {
                        priority: [Some(25), Some(41)],
                        second_side: true,
                        ..fill(asset, trade.sz.0, trade.sz.0 * trade.px.0)
                    });
                }
                Ok::<_, ()>(Placement {
                    oid: 8,
                    client_id: None,
                    fills,
                    check_resting_priority: true,
                })
            },
        )
        .unwrap();
    // Two lots were matched. The three resting lots use the order's own price.
    assert_eq!(result.priority_total, 41 + 3 * 15 * 100);
    assert_eq!(
        ex.resting_priority_charge([1; 20], asset, 8, 1).unwrap(),
        Some(1)
    );
    assert_eq!(
        ex.resting_priority_charge([2; 20], asset, 8, 1).unwrap(),
        None
    );
    assert_eq!(
        ex.resting_priority_charge([1; 20], asset, 7, 1).unwrap(),
        None
    );
    assert_eq!(
        ex.resting_priority_charge([1; 20], asset, 8, 101_000_001),
        Err(OrderError::Status(0xb6))
    );
}

#[test]
fn resting_priority_spot_conversion_and_discarded_errors() {
    let mut ex = Exchange::new();
    let asset = SpotAsset(0);
    ex.spot_meta.universe.push(SpotPairMeta {
        base: Token(2),
        quote: Token(1),
    });
    ex.spot_meta.tokens = vec![
        SpotTokenMeta {
            sz_decimals: 8,
            wei_decimals: 8,
        },
        SpotTokenMeta {
            sz_decimals: 2,
            wei_decimals: 5,
        },
        SpotTokenMeta {
            sz_decimals: 2,
            wei_decimals: 4,
        },
    ];
    ex.token_prices.insert(Token(1), 350);
    ex.token_prices.insert(Token(2), 100);
    let user = [0x19; 20];
    ex.spot_orders
        .book_mut(asset)
        .insert_order(
            InsertOrderRequest {
                oid: 81,
                user,
                side: Side::Ask,
                limit_px: Px(123),
                sz: Sz(13),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 101,
                cloid: None,
                builder: None,
            },
            &mut UnboundedRiskOracle::default(),
            &mut NoopOverflowSink,
        )
        .unwrap();
    let bid = 20_000_000;
    assert_eq!(
        ex.resting_priority_charge(user, asset, 81, bid),
        Err(OrderError::Status(0x10a))
    );
    let row = exchange::spot_orders::SpotOrder {
        asset,
        price: 123,
        lots: 13,
        side: Side::Ask,
        order_type: PreparedType::Limit(0),
        reduce_only: false,
        client_id: None,
    };
    let inspect = |ex: &mut Exchange| {
        ex.collect_book_placements(
            PlacementGroup {
                user,
                rows: &[row],
                builder: None,
                bid,
            },
            |_, _| {
                Ok::<_, ()>(Placement {
                    oid: 81,
                    client_id: None,
                    fills: vec![],
                    check_resting_priority: true,
                })
            },
        )
        .unwrap()
    };
    let result = inspect(&mut ex);
    assert_eq!(result.priority_total, 0);
    assert_eq!(result.replies[0].unwrap().oid, 81);
    ex.end_state.special_token = Some(2);
    assert_eq!(inspect(&mut ex).priority_total, 112);
}
