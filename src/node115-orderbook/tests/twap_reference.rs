use node115_assets::{
    pdi::Side,
    qtys::{NoopOverflowSink, Px, Sz},
};
use node115_orderbook::{
    ActiveTwap, BookKind, TwapEngine,
    matching::{Book, UnboundedRiskOracle},
    twap_advance::Moment,
};

#[test]
fn missing_reference_reschedules_then_finishes() {
    let user = [9; 20];
    for (kind, mid) in [
        (BookKind::Perp, Some(Px(100))),
        (BookKind::Spot, Some(Px(0))),
        (BookKind::Spot, None),
    ] {
        let mut engine = TwapEngine::new();
        let mut book = Book::new_with_kind(kind);
        let mut risk = UnboundedRiskOracle::default();
        let start = Moment::new(739000, 86380, 7).unwrap();
        let next = Moment::new(739001, 10, 7).unwrap();
        engine.add_twap(
            ActiveTwap {
                twap_id: 1,
                user,
                side: Side::Bid,
                reduce_only: false,
                randomize: false,
                tick: 1,
            },
            Sz(20),
            60.0,
            start,
        );
        let last = Moment::new(739001, 40, 7).unwrap();
        for (i, now) in [start, next, last].into_iter().enumerate() {
            let key = engine.tracker.queue.pop().unwrap().0;
            assert_eq!((key.user, key.order_id), (user, 1));
            assert_eq!((key.days, key.seconds, key.nanos), now.fields());
            assert!(
                engine
                    .execute_slice(
                        user,
                        1,
                        7,
                        now,
                        1700000000000,
                        mid,
                        &mut book,
                        &mut risk,
                        &mut NoopOverflowSink
                    )
                    .is_none()
            );
            assert_eq!(book.bbo(), (None, None));
            if i < 2 {
                let order = engine
                    .tracker
                    .users
                    .get_mut(&user)
                    .unwrap()
                    .get_mut(&1)
                    .unwrap();
                assert_eq!((order.counter, order.filled, order.due), (2 + i as u64, 0, [next, last][i]));
                assert_eq!(engine.tracker.queue.len(), 1);
                assert!(engine.meta.contains_key(&(user, 1)));
            }
        }
        assert!(engine.tracker.queue.is_empty());
        assert!(engine.tracker.users.is_empty());
        assert!(engine.meta.is_empty());
    }
}

#[test]
fn either_missing_perp_side_advances_without_consuming_depth() {
    use node115_orderbook::{matching::InsertOrderRequest, tif_name_codec::Tif};
    for side in [Side::Bid, Side::Ask] {
        let mut engine = TwapEngine::new();
        let mut book = Book::new_with_kind(BookKind::Perp);
        let mut risk = UnboundedRiskOracle::default();
        book.insert_order(
            InsertOrderRequest {
                oid: 2,
                user: [2; 20],
                side,
                limit_px: Px(100),
                sz: Sz(10),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 1,
                cloid: None,
                builder: None,
            },
            &mut risk,
            &mut NoopOverflowSink,
        )
        .unwrap();
        let depth = [Side::Bid, Side::Ask].map(|s| book.l2_levels(s, 1));
        let now = Moment::new(739000, 100, 0).unwrap();
        let user = [1; 20];
        engine.add_twap(
            ActiveTwap {
                twap_id: 1,
                user,
                side: Side::Bid,
                reduce_only: false,
                randomize: false,
                tick: 1,
            },
            Sz(10),
            60.0,
            now,
        );
        engine.tracker.queue.pop().unwrap();
        assert!(
            engine
                .execute_slice(
                    user,
                    1,
                    3,
                    now,
                    1700000000000,
                    None,
                    &mut book,
                    &mut risk,
                    &mut NoopOverflowSink
                )
                .is_none()
        );
        assert_eq!(depth, [Side::Bid, Side::Ask].map(|s| book.l2_levels(s, 1)));
        assert_eq!(engine.tracker.users[&user][&1].counter, 2);
        assert_eq!(engine.tracker.queue.pop().unwrap().0.seconds, 130);
        assert!(engine.tracker.queue.is_empty());
    }
}

#[test]
fn zero_tick_advances_then_finishes_instead_of_stranding() {
    // Spot book with a present midpoint, so the missing-reference path is
    // not taken; tick == 0 makes limit_price return None. The TWAP must
    // still advance on each due slice and finish/remove itself, exactly
    // like the missing-reference case above.
    let user = [9; 20];
    let mut engine = TwapEngine::new();
    let mut book = Book::new_with_kind(BookKind::Spot);
    let mut risk = UnboundedRiskOracle::default();
    let start = Moment::new(739000, 86380, 7).unwrap();
    let next = Moment::new(739001, 10, 7).unwrap();
    let last = Moment::new(739001, 40, 7).unwrap();
    engine.add_twap(
        ActiveTwap {
            twap_id: 1,
            user,
            side: Side::Bid,
            reduce_only: false,
            randomize: false,
            tick: 0,
        },
        Sz(20),
        60.0,
        start,
    );
    for (i, now) in [start, next, last].into_iter().enumerate() {
        assert_eq!(engine.drain_due(now), vec![(user, 1)], "slice {i}");
        assert!(
            engine
                .execute_slice(
                    user,
                    1,
                    7,
                    now,
                    1700000000000,
                    Some(Px(100)),
                    &mut book,
                    &mut risk,
                    &mut NoopOverflowSink
                )
                .is_none(),
            "slice {i}"
        );
        if i < 2 {
            assert_eq!(engine.tracker.users[&user][&1].counter, 2 + i as u64);
            assert_eq!(engine.tracker.queue.len(), 1);
            assert!(engine.meta.contains_key(&(user, 1)));
        }
    }
    assert!(engine.tracker.queue.is_empty());
    assert!(engine.tracker.users.is_empty());
    assert!(engine.meta.is_empty());
}
