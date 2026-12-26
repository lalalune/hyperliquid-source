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
fn failed_unlink_leaves_slab_level_and_caller_total_unchanged() {
    let mut slab = OrderSlab::default();
    let mut level = Level::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();

    let s0 = slab
        .insert_and_link(make_record(1, u64::MAX, 50), &mut level, None, &mut total, &mut sink)
        .unwrap();
    let s1 = slab
        .insert_and_link(make_record(2, 100, 30), &mut level, None, &mut total, &mut sink)
        .unwrap();
    assert_eq!(slab.len(), 2);
    assert_eq!(total, Sz(80));
    assert_eq!(level.order_count, 2);

    // Unlinking s0 fails NegativePriceKey because (u64::MAX as i64) < 0.
    assert_eq!(
        slab.unlink(s0, Some(&mut level), &mut total, &mut sink),
        Err(SlabError::NegativePriceKey)
    );

    // Slab, level, and caller_total must remain completely unchanged.
    assert_eq!(slab.len(), 2);
    assert!(slab.get(s0).is_some());
    assert_eq!(total, Sz(80));
    assert_eq!(level.order_count, 2);
    assert_eq!(level.total_sz, Sz(80));
    assert_eq!(level.head, Some(s0));

    // Unlinking valid neighbour s1 must still succeed (s0 is still occupied).
    let res = slab
        .unlink(s1, Some(&mut level), &mut total, &mut sink)
        .expect("neighbour unlink should succeed after failed unlink");
    assert!(res.is_some());
    assert_eq!(slab.len(), 1);
    assert_eq!(total, Sz(50));
    assert_eq!(level.order_count, 1);
}

#[test]
fn unlink_with_mismatched_neighbour_backlink_is_rejected_atomically() {
    let mut slab = OrderSlab::default();
    let mut level = Level::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();
    let mut slots = Vec::new();
    for oid in 1..=4 {
        slots.push(
            slab.insert_and_link(make_record(oid, 100, 10), &mut level, None, &mut total, &mut sink)
                .unwrap(),
        );
    }
    // Corrupt A.next to point at C, skipping B, while B.prev still names A.
    slab.get_mut(slots[0]).unwrap().next = Some(slots[2]);
    assert_eq!(
        slab.unlink(slots[1], Some(&mut level), &mut total, &mut sink),
        Err(SlabError::MissingNeighbour(slots[0]))
    );
    // Nothing was removed or relinked: C stays reachable in the counts and chain.
    assert_eq!(slab.len(), 4);
    assert_eq!(total, Sz(40));
    assert_eq!(level.order_count, 4);
    assert_eq!(level.head, Some(slots[0]));
    assert_eq!(slab.get(slots[0]).unwrap().next, Some(slots[2]));
    assert_eq!(slab.get(slots[2]).unwrap().prev, Some(slots[1]));
}
