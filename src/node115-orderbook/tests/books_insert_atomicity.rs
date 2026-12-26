use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{Books, InsertError, InsertOrderRequest, UnboundedRiskOracle};

fn make_req(oid: u64, sz: u64) -> InsertOrderRequest {
    InsertOrderRequest {
        oid,
        user: [0x11; 20],
        side: Side::Ask,
        limit_px: Px(100),
        sz: Sz(sz),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: 1_000 + oid,
        cloid: None,
        builder: None,
    }
}

#[test]
fn failed_first_insert_leaves_no_phantom_book() {
    let mut books: Books<u64> = Books::new();
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();

    // Zero-size first order for a new asset is rejected ...
    assert_eq!(
        books.insert_order(7, make_req(1, 0), &mut risk, &mut sink),
        Err(InsertError::ZeroSize)
    );
    // ... and must not materialise an empty book for that asset.
    assert_eq!(books.len(), 0);
    assert!(books.is_empty());
    assert!(books.get(&7).is_none());
    assert_eq!(books.iter().count(), 0);

    // A valid first order still creates the book and rests.
    books
        .insert_order(7, make_req(2, 10), &mut risk, &mut sink)
        .unwrap();
    assert_eq!(books.len(), 1);
    assert_eq!(books.get(&7).unwrap().total_open_orders(), 1);

    // A failed insert into an existing book keeps that book and its order.
    assert_eq!(
        books.insert_order(7, make_req(2, 5), &mut risk, &mut sink),
        Err(InsertError::DuplicateOid(2))
    );
    assert_eq!(books.len(), 1);
    assert_eq!(books.get(&7).unwrap().total_open_orders(), 1);
}
