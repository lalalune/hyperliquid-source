use node115_assets::{
    pdi::Side,
    qtys::{NoopOverflowSink, Px, Sz},
};
use node115_orderbook::{
    ActiveTwap, BookKind, TwapEngine,
    matching::{Book, InsertOrderRequest, UnboundedRiskOracle},
    tif_name_codec::Tif,
    twap_advance::Moment,
};

#[test]
fn spot_small_notional_flushes_into_matcher_and_finishes() {
    let user = [1; 20];
    let mut book = Book::new_with_kind(BookKind::Spot);
    let mut risk = UnboundedRiskOracle::default();
    book.insert_order(
        InsertOrderRequest {
            oid: 1,
            user: [2; 20],
            side: Side::Ask,
            limit_px: Px(100),
            sz: Sz(1_000_000),
            tif: Tif::Gtc,
            reduce_only: false,
            timestamp: 0,
            cloid: None,
            builder: None,
        },
        &mut risk,
        &mut NoopOverflowSink,
    )
    .unwrap();
    let mut engine = TwapEngine::new();
    let now = Moment::new(739000, 0, 0).unwrap();
    engine.add_twap(
        ActiveTwap {
            twap_id: 7,
            user,
            side: Side::Bid,
            reduce_only: false,
            randomize: false,
            tick: 1,
        },
        Sz(1_000_000),
        600.0,
        now,
    );
    assert_eq!(engine.drain_due(now), vec![(user, 7)]);
    let result = engine
        .execute_slice(
            user,
            7,
            2,
            now,
            20,
            Some(Px(100)),
            &mut book,
            &mut risk,
            &mut NoopOverflowSink,
        )
        .unwrap();
    assert_eq!(result.slice_limit_px, Px(103));
    // 1,000,000 * 103 is below the native spot 3,000,000,000 threshold.
    // At the perpetual threshold this incorrectly submits only 116,500.
    assert_eq!(result.slice_sz, Sz(1_000_000));
    assert_eq!(result.filled_sz, Sz(1_000_000));
    assert!(result.finished);
    assert!(result.outcome.is_ok());
    assert!(engine.tracker.users.is_empty());
    assert!(engine.tracker.queue.is_empty());
    assert!(engine.meta.is_empty());
    assert_eq!(book.bbo(), (None, None));
}
