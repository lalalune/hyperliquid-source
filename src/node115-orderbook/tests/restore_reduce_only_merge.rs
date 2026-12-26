use std::collections::VecDeque;

use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_orderbook::matching::{
    Book, BookKind, InsertOrderRequest, UnboundedRiskOracle,
};
use node115_orderbook::tif_name_codec::Tif;

fn reduce_only_ask(oid: u64, px: u64) -> InsertOrderRequest {
    InsertOrderRequest {
        oid,
        user: [1; 20],
        side: Side::Ask,
        limit_px: Px(px),
        sz: Sz(10),
        tif: Tif::Gtc,
        reduce_only: true,
        timestamp: oid * 10,
        cloid: None,
        builder: None,
    }
}

#[test]
fn restoring_detached_queue_keeps_orders_queued_meanwhile() {
    let mut book = Book::new_with_kind(BookKind::Perp);
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = NoopOverflowSink;
    let user = [1; 20];

    book.insert_order(reduce_only_ask(1, 100), &mut risk, &mut sink)
        .unwrap();
    assert_eq!(book.reduce_only_order_ids(&user), vec![1]);

    // Detach the queue, rest another reduce-only order, then restore.
    let detached = book.take_reduce_only_orders(&user);
    book.insert_order(reduce_only_ask(2, 101), &mut risk, &mut sink)
        .unwrap();
    assert_eq!(book.reduce_only_order_ids(&user), vec![2]);

    book.restore_reduce_only_orders(user, detached);
    assert_eq!(book.reduce_only_order_ids(&user), vec![1, 2]);

    // Restoring an empty detached queue must not clear the live queue.
    book.restore_reduce_only_orders(user, VecDeque::new());
    assert_eq!(book.reduce_only_order_ids(&user), vec![1, 2]);
}
