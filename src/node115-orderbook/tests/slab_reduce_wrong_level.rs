use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::{Level, OrderRecord, OrderSlab, SlabError};

fn make_record(oid: u64, px: u64, sz: u64) -> OrderRecord {
    OrderRecord {
        oid,
        user: [0x11; 20],
        side: Side::Ask,
        limit_px: Px(px),
        sz: Sz(sz),
        orig_sz: Sz(sz),
        reduce_only: false,
        timestamp: 1_000 + oid,
        tif: None,
        cloid: None,
        builder: None,
        prev: None,
        next: None,
        peer_oid: None,
        parent_oid: None,
        child_oids: Vec::new(),
    }
}

#[test]
fn reduce_through_a_level_the_slot_is_not_linked_into_changes_nothing() {
    let mut slab = OrderSlab::default();
    let mut level_x = Level::default();
    let mut level_y = Level::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();
    let slot_x = slab
        .insert_and_link(
            make_record(1, 100, 10),
            &mut level_x,
            None,
            &mut total,
            &mut sink,
        )
        .unwrap();
    slab.insert_and_link(
        make_record(2, 200, 30),
        &mut level_y,
        None,
        &mut total,
        &mut sink,
    )
    .unwrap();
    assert_eq!(total, Sz(40));

    assert_eq!(
        slab.reduce_order_sz(slot_x, Sz(4), &mut level_y, &mut total, &mut sink),
        None
    );
    assert_eq!(slab.get(slot_x).unwrap().sz, Sz(10));
    assert_eq!(level_x.total_sz, Sz(10));
    assert_eq!(level_y.total_sz, Sz(30));
    assert_eq!(total, Sz(40));

    // Reducing through its own level still works.
    assert_eq!(
        slab.reduce_order_sz(slot_x, Sz(4), &mut level_x, &mut total, &mut sink),
        Some(Sz(6))
    );
    assert_eq!(level_x.total_sz, Sz(6));
    assert_eq!(total, Sz(36));
}
