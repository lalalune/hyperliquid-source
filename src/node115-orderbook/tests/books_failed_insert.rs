use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{Books, InsertError, InsertOrderRequest, UnboundedRiskOracle};

fn make_req(oid: u64, px: u64, sz: u64) -> InsertOrderRequest {
    InsertOrderRequest {
        oid,
        user: [0x01; 20],
        side: Side::Ask,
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
fn failed_first_insert_leaves_no_empty_book() {
    let mut books: Books<u64> = Books::new();
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();

    assert_eq!(
        books.insert_order(7, make_req(1, 100, 0), &mut risk, &mut sink),
        Err(InsertError::ZeroSize)
    );
    assert_eq!(books.len(), 0);
    assert!(books.is_empty());
    assert!(books.get(&7).is_none());

    // The first accepted order creates the book as before.
    books
        .insert_order(7, make_req(2, 100, 5), &mut risk, &mut sink)
        .unwrap();
    assert_eq!(books.len(), 1);
    assert_eq!(books.bbo(&7), (None, Some(Px(100))));

    // A later rejection keeps the existing book and its resting order.
    assert_eq!(
        books.insert_order(7, make_req(3, 100, 0), &mut risk, &mut sink),
        Err(InsertError::ZeroSize)
    );
    assert_eq!(books.len(), 1);
    assert_eq!(books.bbo(&7), (None, Some(Px(100))));
}
