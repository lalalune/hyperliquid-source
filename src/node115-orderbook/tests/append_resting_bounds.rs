use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_orderbook::matching::{Book, InsertError, InsertOrderRequest, MAX_ORDER_CAP};
use node115_orderbook::tif_name_codec::Tif;

fn req(px: u64, sz: u64) -> InsertOrderRequest {
    InsertOrderRequest {
        oid: 1,
        user: [1; 20],
        side: Side::Ask,
        limit_px: Px(px),
        sz: Sz(sz),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: 10,
        cloid: None,
        builder: None,
    }
}

#[test]
fn append_resting_rejects_remainder_above_request_and_out_of_bounds_price() {
    let mut sink = NoopOverflowSink;
    let mut book = Book::new();

    assert_eq!(
        book.append_resting(&req(100, 10), Sz(11), None, &mut sink),
        Err(InsertError::ExceedsRequestedSize)
    );
    assert_eq!(
        book.append_resting(&req(0, 10), Sz(10), None, &mut sink),
        Err(InsertError::ZeroPrice)
    );
    assert_eq!(
        book.append_resting(&req(MAX_ORDER_CAP + 1, 10), Sz(10), None, &mut sink),
        Err(InsertError::ExceedsMaxCap)
    );
    assert_eq!(book.total_open_orders(), 0);
    assert_eq!(book.total_sz(), Sz(0));
    assert_eq!(book.bbo(), (None, None));

    // A remainder equal to the request still rests.
    book.append_resting(&req(100, 10), Sz(10), None, &mut sink)
        .unwrap();
    assert_eq!(book.get_order(1).unwrap().sz, Sz(10));
    assert_eq!(book.get_order(1).unwrap().orig_sz, Sz(10));
}
