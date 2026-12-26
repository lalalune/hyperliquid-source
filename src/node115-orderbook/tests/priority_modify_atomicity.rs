use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::{OrderRecord, OrderSlab, PriorityLevelQueue, SlabError};

fn make_record(oid: u64, sz: u64) -> OrderRecord {
    OrderRecord {
        oid,
        user: [0x11; 20],
        side: Side::Bid,
        limit_px: Px(100),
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
fn modify_through_wrong_level_is_rejected_without_mutation() {
    let mut queue_a = PriorityLevelQueue::new();
    let mut queue_b = PriorityLevelQueue::new();
    let mut slab = OrderSlab::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();
    let mut diffs = Vec::new();

    let slot_a = queue_a
        .insert_resting(
            &mut slab,
            make_record(1, 10),
            None,
            1_001,
            0,
            &mut total,
            &mut diffs,
            &mut sink,
        )
        .unwrap();
    queue_b
        .insert_resting(
            &mut slab,
            make_record(2, 20),
            None,
            1_002,
            0,
            &mut total,
            &mut diffs,
            &mut sink,
        )
        .unwrap();
    diffs.clear();
    let level_a_before = queue_a.level.clone();
    let level_b_before = queue_b.level.clone();

    // Resizing queue A's order through queue B must not touch either
    // level's totals, the book total, the record, or the diff journal.
    assert_eq!(
        queue_b.modify_order_sz(&mut slab, slot_a, Sz(4), 0, &mut total, &mut diffs, &mut sink),
        Err(SlabError::MissingNeighbour(slot_a))
    );
    assert_eq!(slab.get(slot_a).unwrap().sz, Sz(10));
    assert_eq!(total, Sz(30));
    assert_eq!(queue_a.level, level_a_before);
    assert_eq!(queue_b.level, level_b_before);
    assert!(diffs.is_empty());

    // The owning level can still modify it.
    assert!(queue_a
        .modify_order_sz(&mut slab, slot_a, Sz(4), 0, &mut total, &mut diffs, &mut sink)
        .unwrap());
    assert_eq!(slab.get(slot_a).unwrap().sz, Sz(4));
    assert_eq!(total, Sz(24));
    assert_eq!(queue_a.level.total_sz, Sz(4));
    assert_eq!(queue_b.level, level_b_before);
}
