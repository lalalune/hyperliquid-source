use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{
    Book, InsertError, InsertOrderRequest, SlabError, UnboundedRiskOracle,
};

fn make_req(oid: u64, user_byte: u8, side: Side, px: u64, sz: u64) -> InsertOrderRequest {
    InsertOrderRequest {
        oid,
        user: [user_byte; 20],
        side,
        limit_px: Px(px),
        sz: Sz(sz),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: 1_000 + oid,
        cloid: None,
        builder: None,
    }
}

#[test]
fn failed_append_resting_leaves_no_phantom_level_blocking_bbo_or_matching() {
    let mut book = Book::new();
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();

    let good_ask = make_req(1, 0x01, Side::Ask, 100, 10);
    book.insert_order(good_ask, &mut risk, &mut sink).unwrap();
    assert_eq!(book.best_px(Side::Ask), Some(Px(100)));

    // Sign-bit price fails SlabError::NegativePriceKey inside link_resting.
    let bad_ask = make_req(2, 0x02, Side::Ask, u64::MAX, 5);
    assert_eq!(
        book.append_resting(&bad_ask, Sz(5), None, &mut sink),
        Err(InsertError::Slab(SlabError::NegativePriceKey))
    );

    // Book BBO, L2 snapshot, and best_order must remain unaffected (no ghost level at Px(1)).
    assert_eq!(book.best_px(Side::Ask), Some(Px(100)));
    assert_eq!(book.best_order(Side::Ask).map(|o| o.oid), Some(1));
    let l2 = book.l2_levels(Side::Ask, 10);
    assert_eq!(l2.len(), 1);
    assert_eq!(l2[0].px, Px(100));
    assert_eq!(l2[0].sz, Sz(10));
    assert_eq!(l2[0].n_orders, 1);

    // A crossing bid must match oid=1 instead of resting across an uncrossed ghost ask.
    let crossing_bid = make_req(3, 0x03, Side::Bid, 100, 10);
    let outcome = book
        .insert_order(crossing_bid, &mut risk, &mut sink)
        .unwrap();
    assert_eq!(outcome.fills.len(), 1);
    assert_eq!(outcome.fills[0].maker_oid, 1);
    assert!(!book.is_crossed());
}

#[test]
fn append_resting_rejects_zero_price_without_resting_it() {
    let mut book = Book::new();
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();

    let zero_ask = make_req(1, 0x01, Side::Ask, 0, 5);
    assert_eq!(
        book.append_resting(&zero_ask, Sz(5), None, &mut sink),
        Err(InsertError::ZeroPrice)
    );
    assert_eq!(book.best_px(Side::Ask), None);
    assert_eq!(book.total_open_orders(), 0);
    assert!(book.l2_levels(Side::Ask, 10).is_empty());

    // A real ask afterwards is the best quote, not shadowed by a zero level.
    let good_ask = make_req(2, 0x02, Side::Ask, 100, 10);
    book.insert_order(good_ask, &mut risk, &mut sink).unwrap();
    assert_eq!(book.best_px(Side::Ask), Some(Px(100)));
}
