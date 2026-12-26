use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_orderbook::slab::{Level, OrderRecord, OrderSlab, SlabError};

fn order(oid: u64, px: u64) -> OrderRecord {
    OrderRecord {
        oid,
        user: [1; 20],
        side: Side::Bid,
        limit_px: Px(px),
        sz: Sz(5),
        orig_sz: Sz(5),
        reduce_only: false,
        timestamp: oid,
        tif: None,
        cloid: None,
        builder: None,
        prev: None,
        next: None,
        peer_oid: None,
        parent_oid: None,
        child_oids: vec![],
    }
}

#[test]
fn second_live_order_with_same_oid_is_rejected_without_mutation() {
    let mut slab = OrderSlab::new();
    let mut level_a = Level::default();
    let mut level_b = Level::default();
    let mut total = Sz(0);
    let mut sink = NoopOverflowSink;

    slab.insert_and_link(order(7, 100), &mut level_a, None, &mut total, &mut sink)
        .unwrap();

    // Same OID in a different level: both would rest, but every
    // OID-keyed index above the slab can only name one of them.
    assert_eq!(
        slab.insert_and_link(order(7, 101), &mut level_b, None, &mut total, &mut sink),
        Err(SlabError::DuplicateOid(7))
    );
    assert_eq!(slab.len(), 1);
    assert!(level_b.is_empty());
    assert_eq!(level_b.order_count, 0);
    assert_eq!(total, Sz(5));

    // A fresh OID still inserts.
    slab.insert_and_link(order(8, 101), &mut level_b, None, &mut total, &mut sink)
        .unwrap();
    assert_eq!(slab.len(), 2);
    assert_eq!(total, Sz(10));
}
