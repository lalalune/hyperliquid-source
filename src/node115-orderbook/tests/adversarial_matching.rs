//! Adversarial and boundary tests for node #115 orderbook matching, impact walk,
//! deterministic order queries, and trigger OCO isolation (Issue #3915,
//! target SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

use node115_assets::pdi::Side;
use node115_assets::qtys::{Ntl, Px, RecordingOverflowSink, Sz, Szi};
use node115_orderbook::impact_walk::{
    MAX_IMPACT_NOTIONAL_PRODUCT, aggregate_l2_levels, bucket_l2_px, impact_walk_levels,
};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{
    Book, BookKind, Books, CancelError, InsertError, InsertOrderRequest, L2Level,
    MAX_ORDER_CAP, ModifyError, ModifyOrderRequest, OrderStatus, RestingCancelReason, Tpsl,
    TriggerBook, TriggerCondition, TriggerOrder, UnboundedRiskOracle,
};

fn user(tag: u8) -> [u8; 20] {
    [tag; 20]
}

fn req(
    oid: u64,
    u: u8,
    side: Side,
    px: u64,
    sz: u64,
    tif: Tif,
) -> InsertOrderRequest {
    InsertOrderRequest {
        oid,
        user: user(u),
        side,
        limit_px: Px(px),
        sz: Sz(sz),
        tif,
        reduce_only: false,
        timestamp: oid,
        cloid: None,
        builder: None,
    }
}

#[test]
fn impact_walk_0x46a6370_overflow_zero_and_exact_cap_boundaries() {
    let mut sink = RecordingOverflowSink::default();

    // Zero-size level aborts with None
    assert_eq!(
        impact_walk_levels([(Px(100), Sz(0))], Ntl(50), &mut sink),
        None
    );

    // Exact MAX_IMPACT_NOTIONAL_PRODUCT (0x7fff_ffff_ffff_fffe) succeeds
    let half = MAX_IMPACT_NOTIONAL_PRODUCT / 2;
    assert_eq!(half * 2, MAX_IMPACT_NOTIONAL_PRODUCT);
    assert_eq!(
        impact_walk_levels([(Px(2), Sz(half))], Ntl(MAX_IMPACT_NOTIONAL_PRODUCT), &mut sink),
        Some(Px(2))
    );

    // Exceeding MAX_IMPACT_NOTIONAL_PRODUCT by 1 aborts with None
    assert_eq!(
        impact_walk_levels(
            [(Px(1), Sz(MAX_IMPACT_NOTIONAL_PRODUCT + 1))],
            Ntl(10),
            &mut sink,
        ),
        None
    );

    // u64 multiplication carry aborts with None
    assert_eq!(
        impact_walk_levels([(Px(u64::MAX), Sz(2))], Ntl(100), &mut sink),
        None
    );

    // Target smaller than best price -> q = 0 -> count = 0 -> None
    assert_eq!(
        impact_walk_levels([(Px(1000), Sz(10))], Ntl(999), &mut sink),
        None
    );

    // Multi-level partial fill exact floor arithmetic:
    // L1: px=100, sz=10 -> ntl=1000
    // L2: px=200, sz=10 -> target=1500 -> rem=500 -> q=500/200=2 -> p=400
    // total=1400, count=12 -> 1400 / 12 = 116
    assert_eq!(
        impact_walk_levels([(Px(100), Sz(10)), (Px(200), Sz(10))], Ntl(1500), &mut sink),
        Some(Px(116))
    );
}

#[test]
fn l2_bucketing_floors_bids_and_ceils_asks_deterministically() {
    // 123456 with 3 sig figs -> step 1000: Bid floors to 123000, Ask ceils to 124000
    assert_eq!(bucket_l2_px(Px(123_456), Side::Bid, 3, None), Px(123_000));
    assert_eq!(bucket_l2_px(Px(123_456), Side::Ask, 3, None), Px(124_000));
    // Exact multiple stays unchanged on both sides
    assert_eq!(bucket_l2_px(Px(123_000), Side::Bid, 3, None), Px(123_000));
    assert_eq!(bucket_l2_px(Px(123_000), Side::Ask, 3, None), Px(123_000));

    let raw = [
        L2Level { px: Px(123_900), sz: Sz(5), n_orders: 1 },
        L2Level { px: Px(123_100), sz: Sz(7), n_orders: 2 },
        L2Level { px: Px(122_500), sz: Sz(3), n_orders: 1 },
    ];
    let agg = aggregate_l2_levels(&raw, Side::Bid, Some(3), None, 10);
    assert_eq!(agg.len(), 2);
    assert_eq!(agg[0], L2Level { px: Px(123_000), sz: Sz(12), n_orders: 3 });
    assert_eq!(agg[1], L2Level { px: Px(122_000), sz: Sz(3), n_orders: 1 });
}

#[test]
fn matching_alo_ioc_stp_oi_cap_and_zero_validation() {
    let mut book = Book::new_with_kind(BookKind::Perp);
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();

    // Zero size / zero price / max cap rejections
    assert_eq!(
        book.insert_order(req(1, 1, Side::Bid, 100, 0, Tif::Gtc), &mut risk, &mut sink),
        Err(InsertError::ZeroSize)
    );
    assert_eq!(
        book.insert_order(req(2, 1, Side::Bid, 0, 10, Tif::Gtc), &mut risk, &mut sink),
        Err(InsertError::ZeroPrice)
    );
    assert_eq!(
        book.insert_order(
            req(3, 1, Side::Bid, 100, MAX_ORDER_CAP + 1, Tif::Gtc),
            &mut risk,
            &mut sink,
        ),
        Err(InsertError::ExceedsMaxCap)
    );

    // Seed ask at 100 for user 1 (sz 10)
    let r = book
        .insert_order(req(10, 1, Side::Ask, 100, 10, Tif::Gtc), &mut risk, &mut sink)
        .unwrap();
    assert_eq!(r.status, OrderStatus::Resting { oid: 10, remaining: Sz(10) });

    // ALO bid crossing 100 is rejected without mutating book
    assert_eq!(
        book.insert_order(req(11, 2, Side::Bid, 100, 5, Tif::Alo), &mut risk, &mut sink),
        Err(InsertError::BadAloPx { bbo: (None, Some(Px(100))) })
    );
    assert_eq!(book.total_open_orders(), 1);

    // IOC bid that cannot cross is rejected with IocCancel
    assert_eq!(
        book.insert_order(req(12, 2, Side::Bid, 99, 5, Tif::Ioc), &mut risk, &mut sink),
        Err(InsertError::IocCancel)
    );

    // IOC bid larger than resting ask partially fills and cancels remainder
    let ioc = book
        .insert_order(req(13, 2, Side::Bid, 105, 14, Tif::Ioc), &mut risk, &mut sink)
        .unwrap();
    assert_eq!(
        ioc.status,
        OrderStatus::IocRemainderCancelled {
            filled: Sz(10),
            cancelled: Sz(4),
        }
    );
    assert_eq!(ioc.fills.len(), 1);
    assert_eq!(ioc.fills[0].px, Px(100));
    assert_eq!(ioc.fills[0].sz, Sz(10));
    assert_eq!(book.total_open_orders(), 0);
    assert_eq!(book.last_trade_px(), Some(Px(100)));

    // Self-trade prevention: user 1 rests ask at 200, then submits crossing bid at 200
    book.insert_order(req(20, 1, Side::Ask, 200, 8, Tif::Gtc), &mut risk, &mut sink)
        .unwrap();
    let stp = book
        .insert_order(req(21, 1, Side::Bid, 200, 5, Tif::Gtc), &mut risk, &mut sink)
        .unwrap();
    assert!(stp.fills.is_empty());
    assert_eq!(
        stp.cancelled_resting,
        vec![(20, RestingCancelReason::SelfTrade)]
    );
    assert_eq!(stp.status, OrderStatus::Resting { oid: 21, remaining: Sz(5) });
    book.assert_not_crossed();

    // Open interest cap blocks new opening order when cap is exceeded
    book.set_open_interest_cap(Some(Sz(10)), Sz(10));
    assert_eq!(
        book.insert_order(req(22, 2, Side::Ask, 250, 1, Tif::Gtc), &mut risk, &mut sink),
        Err(InsertError::OpenInterestCapExceeded)
    );
    // Reduce-only order is allowed even at OI cap when user has opposite position
    risk.positions.insert(user(2), Szi(5));
    let mut ro = req(23, 2, Side::Ask, 250, 3, Tif::Gtc);
    ro.reduce_only = true;
    let ro_out = book.insert_order(ro, &mut risk, &mut sink).unwrap();
    assert_eq!(ro_out.status, OrderStatus::Resting { oid: 23, remaining: Sz(3) });
}

#[test]
fn deterministic_open_orders_books_iter_and_modify_cloid_lifecycle() {
    let mut books: Books<u32> = Books::new();
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();

    let cloid_a = [0xaa; 16];
    let cloid_b = [0xbb; 16];

    // Insert bids and asks out of OID order across two assets
    let mut r1 = req(30, 1, Side::Bid, 100, 5, Tif::Gtc);
    r1.cloid = Some(cloid_a);
    books.insert_order(2, r1, &mut risk, &mut sink).unwrap();
    books
        .insert_order(2, req(10, 1, Side::Bid, 102, 4, Tif::Gtc), &mut risk, &mut sink)
        .unwrap();
    books
        .insert_order(2, req(20, 2, Side::Bid, 102, 6, Tif::Gtc), &mut risk, &mut sink)
        .unwrap();
    books
        .insert_order(2, req(40, 1, Side::Ask, 110, 7, Tif::Gtc), &mut risk, &mut sink)
        .unwrap();
    books
        .insert_order(0, req(5, 1, Side::Bid, 50, 2, Tif::Gtc), &mut risk, &mut sink)
        .unwrap();

    // Books::iter yields ascending asset order
    let asset_ids: Vec<u32> = books.iter().map(|(&a, _)| a).collect();
    assert_eq!(asset_ids, vec![0, 2]);

    // Book::open_orders yields bids best-to-worst FIFO (102: [10, 20], 100: [30]), then asks (110: [40])
    let b2 = books.get(&2).unwrap();
    let all_oids: Vec<u64> = b2.open_orders().into_iter().map(|o| o.oid).collect();
    assert_eq!(all_oids, vec![10, 20, 30, 40]);

    // Book::open_orders_for_user yields ascending OID order
    let u1_b2: Vec<u64> = b2
        .open_orders_for_user(&user(1))
        .into_iter()
        .map(|o| o.oid)
        .collect();
    assert_eq!(u1_b2, vec![10, 30, 40]);

    // Books::open_orders_for_user spans all assets in (asset, oid) order
    let u1_all: Vec<(u32, u64)> = books
        .open_orders_for_user(&user(1))
        .into_iter()
        .map(|(&a, o)| (a, o.oid))
        .collect();
    assert_eq!(u1_all, vec![(0, 5), (2, 10), (2, 30), (2, 40)]);

    // Unknown user returns empty
    assert!(books.open_orders_for_user(&user(99)).is_empty());

    // Modify order 30 -> 31 updating cloid_a to cloid_b
    let (old, new_out) = books
        .modify_order(
            &2,
            ModifyOrderRequest {
                old_oid: 30,
                new_oid: 31,
                user: user(1),
                new_side: Side::Bid,
                new_limit_px: Px(101),
                new_sz: Sz(9),
                new_tif: Tif::Gtc,
                new_reduce_only: false,
                timestamp: 31,
                new_cloid: Some(cloid_b),
            },
            &mut risk,
            &mut sink,
        )
        .unwrap();
    assert_eq!(old.oid, 30);
    assert_eq!(new_out.status, OrderStatus::Resting { oid: 31, remaining: Sz(9) });
    assert!(books.get(&2).unwrap().get_order_by_cloid(&user(1), cloid_a).is_none());
    assert_eq!(
        books.get(&2).unwrap().get_order_by_cloid(&user(1), cloid_b).unwrap().oid,
        31
    );

    // Wrong-user cancel rejected cleanly
    assert_eq!(
        books.cancel_order(&2, &user(2), 31, &mut sink),
        Err(CancelError::WrongOwner)
    );
    assert_eq!(
        books.modify_order(
            &999,
            ModifyOrderRequest {
                old_oid: 1,
                new_oid: 2,
                user: user(1),
                new_side: Side::Bid,
                new_limit_px: Px(10),
                new_sz: Sz(1),
                new_tif: Tif::Gtc,
                new_reduce_only: false,
                timestamp: 1,
                new_cloid: None,
            },
            &mut risk,
            &mut sink,
        ),
        Err(ModifyError::Cancel(CancelError::NotFound))
    );
}

#[test]
fn trigger_book_oco_peer_isolation_and_deterministic_queries() {
    let mut tb = TriggerBook::new();
    let mut book = Book::new();
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();

    // Seed resting bid so triggered sell market order fills
    book.insert_order(req(1, 9, Side::Bid, 95, 20, Tif::Gtc), &mut risk, &mut sink)
        .unwrap();

    // User 1 places TP (oid 100) and SL (oid 101) linked as OCO peers
    tb.insert(TriggerOrder {
        oid: 100,
        user: user(1),
        side: Side::Ask,
        limit_px: Px(95),
        sz: Sz(5),
        reduce_only: false,
        is_position_tpsl: true,
        trigger: TriggerCondition {
            is_market: true,
            trigger_px: Px(110),
            tpsl: Tpsl::Tp,
        },
        timestamp: 1,
        cloid: None,
        peer_oid: None,
    });
    tb.insert(TriggerOrder {
        oid: 101,
        user: user(1),
        side: Side::Ask,
        limit_px: Px(95),
        sz: Sz(5),
        reduce_only: false,
        is_position_tpsl: true,
        trigger: TriggerCondition {
            is_market: true,
            trigger_px: Px(90),
            tpsl: Tpsl::Sl,
        },
        timestamp: 2,
        cloid: None,
        peer_oid: None,
    });
    // User 2 places an unrelated trigger with oid 102
    tb.insert(TriggerOrder {
        oid: 102,
        user: user(2),
        side: Side::Bid,
        limit_px: Px(120),
        sz: Sz(3),
        reduce_only: false,
        is_position_tpsl: false,
        trigger: TriggerCondition {
            is_market: false,
            trigger_px: Px(80),
            tpsl: Tpsl::Tp,
        },
        timestamp: 3,
        cloid: None,
        peer_oid: Some(100), // adversarial cross-user peer pointer
    });

    tb.link_oco_peers(&user(1), 100, 101);
    assert_eq!(tb.iter().map(|o| o.oid).collect::<Vec<_>>(), vec![100, 101, 102]);
    assert_eq!(
        tb.orders_for_user(&user(1)).into_iter().map(|o| o.oid).collect::<Vec<_>>(),
        vec![100, 101]
    );
    assert!(tb.cancel(&user(2), 100).is_none());

    // Mark jumps to 110 -> user 1 TP (100) fires and cancels peer 101; user 2 (102) stays untouched
    let fired = tb.trigger_on_mark(Px(110), 50, &mut book, &mut risk, &mut sink);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].oid, 100);
    assert_eq!(fired[0].cancelled_peer_oid, Some(101));
    assert!(fired[0].outcome.is_ok());
    assert_eq!(tb.len(), 1);
    assert!(tb.get(102).is_some());
}

#[test]
fn same_price_modify_rejoins_the_tail_even_when_size_decreases() {
    // #115 0x2c27564 removes the hit. With priority cleared at 0x2c277b1,
    // 0x23ee9ca appends behind the surviving ordinary order.
    for priority in [None, Some(7)] {
        for size in [3, 4, 5] {
            let mut book = Book::new_with_kind(BookKind::Perp);
            let mut risk = UnboundedRiskOracle::default();
            let mut sink = RecordingOverflowSink::default();
            let old = req(1, 1, Side::Bid, 100, 4, Tif::Alo);
            let peer = req(2, 2, Side::Bid, 100, 1, Tif::Alo);
            book.append_resting(&old, old.sz, priority, &mut sink).unwrap();
            book.append_resting(&peer, peer.sz, None, &mut sink).unwrap();
            assert_eq!(book.best_order(old.side).unwrap().oid, old.oid);

            let amendment = ModifyOrderRequest {
                old_oid: old.oid,
                new_oid: 3,
                user: old.user,
                new_side: old.side,
                new_limit_px: old.limit_px,
                new_sz: Sz(size),
                new_tif: old.tif,
                new_reduce_only: old.reduce_only,
                timestamp: 3,
                new_cloid: None,
            };
            book.modify_order(amendment, &mut risk, &mut sink).unwrap();

            let fifo: Vec<_> = book.open_orders().iter().map(|o| (o.oid, o.sz)).collect();
            assert_eq!(fifo, [(2, Sz(1)), (3, Sz(size))], "{priority:?} {size}");
            assert_eq!(book.order_priority(3), None);
            assert!(book.get_order(1).is_none());
            assert_eq!(book.total_sz(), Sz(1 + size));
        }
    }
}

#[test]
fn tif_before_price_cap_crossing_alo_returns_bbo() {
    let mut book = Book::new_with_kind(BookKind::Perp);
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();
    book.insert_order(req(1, 1, Side::Ask, 100, 2, Tif::Gtc), &mut risk, &mut sink)
        .unwrap();

    let mut bid = req(2, 2, Side::Bid, MAX_ORDER_CAP + 1, 1, Tif::Alo);
    assert_eq!(
        book.insert_order(bid.clone(), &mut risk, &mut sink),
        Err(InsertError::BadAloPx { bbo: (None, Some(Px(100))) })
    );
    bid.tif = Tif::Ioc;
    assert_eq!(
        book.insert_order(bid, &mut risk, &mut sink),
        Err(InsertError::ExceedsMaxCap)
    );
    assert_eq!(book.get_order(1).unwrap().sz, Sz(2));
    assert_eq!(book.total_open_orders(), 1);
}

#[test]
fn tif_before_price_cap_non_crossing_market_tags_cancel() {
    let mut book = Book::new_with_kind(BookKind::Perp);
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();
    book.insert_order(req(1, 1, Side::Bid, 100, 2, Tif::Gtc), &mut risk, &mut sink)
        .unwrap();

    for tif in [Tif::Ioc, Tif::FrontendMarket, Tif::LiquidationMarket] {
        let ask = req(2, 2, Side::Ask, MAX_ORDER_CAP + 1, 1, tif);
        assert_eq!(
            book.insert_order(ask, &mut risk, &mut sink),
            Err(InsertError::IocCancel),
            "{tif:?}"
        );
    }
    for tif in [Tif::Alo, Tif::Gtc] {
        let ask = req(2, 2, Side::Ask, MAX_ORDER_CAP + 1, 1, tif);
        assert_eq!(
            book.insert_order(ask, &mut risk, &mut sink),
            Err(InsertError::ExceedsMaxCap)
        );
    }
    assert_eq!(book.total_open_orders(), 1);
    let ask = req(2, 2, Side::Ask, MAX_ORDER_CAP, 1, Tif::Gtc);
    book.insert_order(ask, &mut risk, &mut sink).unwrap();
    assert_eq!(book.bbo(), (Some(Px(100)), Some(Px(MAX_ORDER_CAP))));
}

#[test]
fn tif_before_price_cap_preserves_existing_admission_conflicts() {
    // Compatibility controls for combinations outside the proven TIF paths.
    let cloid = [9; 16];
    for reason in [
        InsertError::DuplicateOid(1),
        InsertError::DuplicateCloid(cloid),
        InsertError::OpenInterestCapExceeded,
    ] {
        let mut book = Book::new_with_kind(BookKind::Perp);
        let mut risk = UnboundedRiskOracle::default();
        let mut sink = RecordingOverflowSink::default();
        let mut maker = req(1, 1, Side::Ask, 100, 1, Tif::Gtc);
        maker.cloid = Some(cloid);
        book.insert_order(maker, &mut risk, &mut sink).unwrap();
        if reason == InsertError::OpenInterestCapExceeded {
            book.set_open_interest_cap(Some(Sz(10)), Sz(10));
        }
        for tif in [Tif::Gtc, Tif::Alo, Tif::Ioc] {
            for (side, px, expected) in [
                (Side::Ask, MAX_ORDER_CAP, reason),
                (Side::Ask, MAX_ORDER_CAP + 1, InsertError::ExceedsMaxCap),
                (Side::Bid, MAX_ORDER_CAP + 1, InsertError::ExceedsMaxCap),
            ] {
                let mut order = req(2, 1, side, px, 1, tif);
                if reason == InsertError::DuplicateOid(1) {
                    order.oid = 1;
                } else if reason == InsertError::DuplicateCloid(cloid) {
                    order.cloid = Some(cloid);
                }
                assert_eq!(
                    book.insert_order(order, &mut risk, &mut sink),
                    Err(expected),
                    "{reason:?} {tif:?} {side:?} {px}"
                );
                assert_eq!(book.total_open_orders(), 1);
                assert_eq!(book.get_order(1).unwrap().sz, Sz(1));
            }
        }
    }
}
