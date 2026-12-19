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
fn insert_rejects_missing_prev_without_self_cycle_or_partial_mutation() {
    // Case 1: stale level.tail points to slab.next_free (vacant slot 0).
    // Before fix: allocates slot 0 first, links slot 0 to itself, and returns Ok(0).
    let mut slab = OrderSlab::default();
    let mut level = Level::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();

    let s0 = slab
        .insert_and_link(make_record(1, 100, 50), &mut level, None, &mut total, &mut sink)
        .unwrap();
    assert_eq!(s0, 0);
    // Unlink from slab without updating level (so slot 0 is vacant / next_free == 0, level.tail == Some(0)).
    slab.unlink(s0, None, &mut total, &mut sink).unwrap();
    assert_eq!(slab.len(), 0);
    let level_before = level.clone();

    assert_eq!(
        slab.insert_and_link(make_record(2, 100, 30), &mut level, None, &mut total, &mut sink),
        Err(SlabError::MissingNeighbour(0))
    );
    assert_eq!(slab.len(), 0);
    assert!(slab.get(0).is_none());
    assert_eq!(total, Sz::ZERO);
    assert_eq!(level, level_before);

    // Case 2: out-of-bounds level.tail must leave slab, level, and caller_total untouched.
    let mut slab2 = OrderSlab::default();
    let mut level2 = Level {
        head: Some(99),
        tail: Some(99),
        cursor: None,
        total_sz: Sz(10),
        order_count: 1,
    };
    let level2_before = level2.clone();
    let mut total2 = Sz(10);

    assert_eq!(
        slab2.insert_and_link(make_record(3, 100, 25), &mut level2, None, &mut total2, &mut sink),
        Err(SlabError::MissingNeighbour(99))
    );
    assert_eq!(slab2.len(), 0);
    assert_eq!(slab2.slot_len(), 0);
    assert_eq!(total2, Sz(10));
    assert_eq!(level2, level2_before);
}
