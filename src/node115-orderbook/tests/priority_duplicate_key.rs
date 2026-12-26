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
fn duplicate_priority_key_is_rejected_without_mutation() {
    let mut queue = PriorityLevelQueue::new();
    let mut slab = OrderSlab::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();
    let mut diffs = Vec::new();

    let first = queue
        .insert_resting(
            &mut slab,
            make_record(7, 10),
            Some(5),
            1_001,
            0,
            &mut total,
            &mut diffs,
            &mut sink,
        )
        .unwrap();
    let level_before = queue.level.clone();

    // Same (oid, priority) key again: must not shadow the first entry.
    assert_eq!(
        queue.insert_resting(
            &mut slab,
            make_record(7, 10),
            Some(5),
            1_002,
            0,
            &mut total,
            &mut diffs,
            &mut sink,
        ),
        Err(SlabError::DuplicatePriorityOrder(7))
    );
    assert_eq!(slab.len(), 1);
    assert_eq!(total, Sz(10));
    assert_eq!(queue.level, level_before);
    assert_eq!(queue.priority_orders.len(), 1);
    assert_eq!(
        queue
            .priority_orders
            .values()
            .copied()
            .collect::<Vec<_>>(),
        vec![first]
    );
    assert_eq!(queue.priority_ring.len(), 1);
    assert_eq!(diffs.len(), 1);

    // A different priority for the same OID is a different key and rests.
    queue
        .insert_resting(
            &mut slab,
            make_record(7, 10),
            Some(6),
            1_003,
            0,
            &mut total,
            &mut diffs,
            &mut sink,
        )
        .unwrap();
    assert_eq!(queue.priority_orders.len(), 2);
}
