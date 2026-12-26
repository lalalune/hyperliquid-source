use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{Book, CancelError, InsertOrderRequest};

fn req(oid: u64, user: u8, cloid: Option<[u8; 16]>) -> InsertOrderRequest {
    InsertOrderRequest {
        oid,
        user: [user; 20],
        side: Side::Ask,
        limit_px: Px(100),
        sz: Sz(10),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: 1_000 + oid,
        cloid,
        builder: None,
    }
}

#[test]
fn cloid_lookup_and_cancel_ignore_an_oid_reused_by_another_owner() {
    let mut book = Book::new();
    let mut sink = RecordingOverflowSink::default();
    let cloid = [7u8; 16];

    // Stored (trigger) order of user 0x01 tracked under oid 5, which then
    // rests as a different owner's order with no client ID.
    book.track_cloid([0x01; 20], cloid, 5);
    book.append_resting(&req(5, 0x02, None), Sz(10), None, &mut sink)
        .unwrap();

    assert!(book.get_order_by_cloid(&[0x01; 20], cloid).is_none());
    assert_eq!(
        book.cancel_by_cloid(&[0x01; 20], cloid, &mut sink),
        Err(CancelError::NotFound)
    );
    // The other owner's resting order is untouched.
    assert_eq!(book.get_order(5).map(|order| order.user), Some([0x02; 20]));
}

#[test]
fn cloid_lookup_and_cancel_still_find_the_owners_resting_order() {
    let mut book = Book::new();
    let mut sink = RecordingOverflowSink::default();
    let cloid = [9u8; 16];

    book.append_resting(&req(6, 0x01, Some(cloid)), Sz(10), None, &mut sink)
        .unwrap();
    assert_eq!(
        book.get_order_by_cloid(&[0x01; 20], cloid).map(|order| order.oid),
        Some(6)
    );
    let cancelled = book.cancel_by_cloid(&[0x01; 20], cloid, &mut sink).unwrap();
    assert_eq!(cancelled.oid, 6);
    assert!(book.get_order(6).is_none());
}
