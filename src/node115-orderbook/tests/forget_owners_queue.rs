use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{Book, InsertOrderRequest, UnboundedRiskOracle};

#[test]
fn forget_owners_keeps_the_queue_of_a_still_resting_reduce_only_order() {
    let user = [7; 20];
    let mut book = Book::new();
    let mut risk = UnboundedRiskOracle::default();
    book.insert_order(
        InsertOrderRequest {
            oid: 7,
            user,
            side: Side::Ask,
            limit_px: Px(100),
            sz: Sz(10),
            tif: Tif::Gtc,
            reduce_only: true,
            timestamp: 1,
            cloid: None,
            builder: None,
        },
        &mut risk,
        &mut NoopOverflowSink,
    )
    .unwrap();
    assert_eq!(book.reduce_only_order_ids(&user), vec![7]);
    assert!(book.has_owner(&user));

    // Owners are forgotten, but the resting order's queue entry survives
    // so a later reconciliation pass can still resize or cancel it.
    book.forget_owners();
    assert!(!book.has_owner(&user));
    assert!(book.get_order(7).is_some());
    assert_eq!(book.reduce_only_order_ids(&user), vec![7]);

    // Once the order is gone, forgetting drops the stale queue entry too.
    book.cancel_order(&user, 7, &mut NoopOverflowSink).unwrap();
    book.forget_owners();
    assert!(book.reduce_only_order_ids(&user).is_empty());
}
