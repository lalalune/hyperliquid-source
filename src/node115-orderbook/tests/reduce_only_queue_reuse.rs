use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz, Szi};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{Book, InsertOrderRequest, UnboundedRiskOracle};

fn req(oid: u64, user: u8, side: Side, px: u64, sz: u64, reduce_only: bool) -> InsertOrderRequest {
    InsertOrderRequest {
        oid,
        user: [user; 20],
        side,
        limit_px: Px(px),
        sz: Sz(sz),
        tif: Tif::Gtc,
        reduce_only,
        timestamp: 1_000 + oid,
        cloid: None,
        builder: None,
    }
}

/// Rest a reduce-only ask oid 1 for `user`, cancel it (its ID stays in the
/// reduce-only queue), then rest oid 1 again for `again_user`.
fn rest_cancel_rerest(book: &mut Book, sink: &mut RecordingOverflowSink, again_user: u8) {
    let first = req(1, 0x01, Side::Ask, 100, 10, true);
    book.append_resting(&first, Sz(10), None, sink).unwrap();
    book.cancel_order(&[0x01; 20], 1, sink).unwrap();
    let again = req(1, again_user, Side::Ask, 100, 10, true);
    book.append_resting(&again, Sz(10), None, sink).unwrap();
}

/// A 1-lot fill for user 0x01 against maker 0x03, which runs the
/// reduce-only reconciliation pass for user 0x01.
fn fill_one_for_user1(
    book: &mut Book,
    risk: &mut UnboundedRiskOracle,
    sink: &mut RecordingOverflowSink,
) {
    let maker = req(2, 0x03, Side::Ask, 90, 1, false);
    book.append_resting(&maker, Sz(1), None, sink).unwrap();
    let taker = req(3, 0x01, Side::Bid, 90, 1, false);
    let outcome = book.insert_order(taker, risk, sink).unwrap();
    assert_eq!(outcome.fills.len(), 1);
    assert!(outcome.cancelled_resting.is_empty());
}

#[test]
fn rerested_reduce_only_oid_is_counted_once_by_reconciliation() {
    let mut book = Book::new();
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();
    // Long 9, plus the 1-lot fill below, covers the 10-lot reduce-only ask.
    risk.positions.insert([0x01; 20], Szi(9));

    rest_cancel_rerest(&mut book, &mut sink, 0x01);
    assert_eq!(book.reduce_only_order_ids(&[0x01; 20]), vec![1]);

    fill_one_for_user1(&mut book, &mut risk, &mut sink);
    // Counted twice, the queue total (20) would exceed the position (10)
    // and reconciliation would cancel the order that exactly fits.
    let resting = book.get_order(1).expect("reduce-only order still rests");
    assert_eq!(resting.sz, Sz(10));
    assert_eq!(book.reduce_only_order_ids(&[0x01; 20]), vec![1]);
}

#[test]
fn stale_reduce_only_id_does_not_shrink_another_owners_reused_oid() {
    let mut book = Book::new();
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();
    // User 0x01 is long 4 (+1 from the fill); user 0x02 reuses oid 1.
    risk.positions.insert([0x01; 20], Szi(4));

    rest_cancel_rerest(&mut book, &mut sink, 0x02);

    fill_one_for_user1(&mut book, &mut risk, &mut sink);
    // User 0x01's stale queued ID must not resize user 0x02's order to
    // user 0x01's position limit.
    let resting = book.get_order(1).expect("other owner's order still rests");
    assert_eq!(resting.user, [0x02; 20]);
    assert_eq!(resting.sz, Sz(10));
    assert!(book.reduce_only_order_ids(&[0x01; 20]).is_empty());
    assert_eq!(book.reduce_only_order_ids(&[0x02; 20]), vec![1]);
}
