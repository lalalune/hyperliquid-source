use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::{OrderRecord, OrderSlab, PriorityKey, PriorityLevelQueue, SlabError};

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
fn stale_priority_index_entry_is_rejected_without_mutation() {
    let mut queue = PriorityLevelQueue::new();
    let mut slab = OrderSlab::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();
    let mut diffs = Vec::new();

    // oid 1 rests as a non-priority order; oid 2 rests with priority 1.
    let plain = queue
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
    queue
        .insert_resting(
            &mut slab,
            make_record(2, 10),
            Some(1),
            1_002,
            0,
            &mut total,
            &mut diffs,
            &mut sink,
        )
        .unwrap();

    // Corrupt the index the way a freed-and-reused slot would: the entry
    // for oid 2 now names oid 1's slot.
    queue
        .priority_orders
        .insert(PriorityKey { oid: 2, priority: 1 }, plain);
    let level_before = queue.level.clone();
    let ring_len = queue.priority_ring.len();

    // A higher-priority order would splice before that stale entry.
    assert_eq!(
        queue.insert_resting(
            &mut slab,
            make_record(3, 5),
            Some(9),
            1_003,
            0,
            &mut total,
            &mut diffs,
            &mut sink,
        ),
        Err(SlabError::MissingNeighbour(plain))
    );
    assert_eq!(slab.len(), 2);
    assert_eq!(total, Sz(20));
    assert_eq!(queue.level, level_before);
    assert_eq!(queue.priority_orders.len(), 1);
    assert_eq!(queue.priority_ring.len(), ring_len);
}

#[test]
fn vacant_cursor_is_rejected_without_mutation() {
    let mut queue = PriorityLevelQueue::new();
    let mut slab = OrderSlab::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();
    let mut diffs = Vec::new();

    queue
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
    // Cursor names a slot that was never occupied.
    queue.level.cursor = Some(99);
    let level_before = queue.level.clone();

    assert_eq!(
        queue.insert_resting(
            &mut slab,
            make_record(2, 5),
            Some(1),
            1_002,
            0,
            &mut total,
            &mut diffs,
            &mut sink,
        ),
        Err(SlabError::MissingNeighbour(99))
    );
    assert_eq!(slab.len(), 1);
    assert_eq!(total, Sz(10));
    assert_eq!(queue.level, level_before);
    assert!(queue.priority_orders.is_empty());
    assert!(queue.priority_ring.is_empty());
}
