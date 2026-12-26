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
fn removing_a_middle_slot_of_another_queue_is_rejected_without_mutation() {
    let mut queue_x = PriorityLevelQueue::new();
    let mut queue_y = PriorityLevelQueue::new();
    let mut slab = OrderSlab::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();
    let mut diffs = Vec::new();
    let mut middle_x = 0;
    for oid in 1..=3 {
        let slot = queue_x
            .insert_resting(
                &mut slab,
                make_record(oid, 10),
                None,
                1_000 + oid,
                0,
                &mut total,
                &mut diffs,
                &mut sink,
            )
            .unwrap();
        if oid == 2 {
            middle_x = slot;
        }
    }
    queue_y
        .insert_resting(
            &mut slab,
            make_record(4, 30),
            None,
            1_004,
            0,
            &mut total,
            &mut diffs,
            &mut sink,
        )
        .unwrap();
    diffs.clear();
    let (x_before, y_before) = (queue_x.level.clone(), queue_y.level.clone());

    assert_eq!(
        queue_y.remove_order(
            &mut slab,
            middle_x,
            None,
            0,
            &mut total,
            &mut diffs,
            &mut sink
        ),
        Err(SlabError::MissingNeighbour(middle_x))
    );
    assert_eq!(slab.len(), 4);
    assert_eq!(total, Sz(60));
    assert_eq!(queue_x.level, x_before);
    assert_eq!(queue_y.level, y_before);
    assert_eq!(slab.level_slots(&queue_x.level).len(), 3);
    assert!(diffs.is_empty());

    // Removing it through its own queue still works.
    let removed = queue_x
        .remove_order(
            &mut slab,
            middle_x,
            None,
            0,
            &mut total,
            &mut diffs,
            &mut sink,
        )
        .unwrap()
        .unwrap();
    assert_eq!(removed.removed.oid, 2);
    assert_eq!(slab.level_slots(&queue_x.level).len(), 2);
}
