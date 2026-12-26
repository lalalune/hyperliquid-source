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
fn insert_before_a_middle_slot_of_another_level_is_rejected_without_mutation() {
    let mut slab = OrderSlab::default();
    let mut level_x = Level::default();
    let mut level_y = Level::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();
    for oid in 1..=3 {
        slab.insert_and_link(
            make_record(oid, 100, 10),
            &mut level_x,
            None,
            &mut total,
            &mut sink,
        )
        .unwrap();
    }
    let y_head = slab
        .insert_and_link(
            make_record(4, 200, 30),
            &mut level_y,
            None,
            &mut total,
            &mut sink,
        )
        .unwrap();
    let middle_x = slab.level_slots(&level_x)[1];
    let (x_before, y_before) = (level_x.clone(), level_y.clone());

    // middle_x is a live slot whose predecessor points at it, so local
    // neighbour checks pass; it just belongs to a different level.
    assert_eq!(
        slab.insert_and_link(
            make_record(5, 200, 7),
            &mut level_y,
            Some(middle_x),
            &mut total,
            &mut sink
        ),
        Err(SlabError::MissingNeighbour(middle_x))
    );
    assert_eq!(slab.len(), 4);
    assert_eq!(total, Sz(60));
    assert_eq!(level_x, x_before);
    assert_eq!(level_y, y_before);
    assert_eq!(slab.level_slots(&level_x).len(), 3);
    assert_eq!(slab.level_slots(&level_y), vec![y_head]);

    // Splicing before this level's own head still works.
    let slot = slab
        .insert_and_link(
            make_record(5, 200, 7),
            &mut level_y,
            Some(y_head),
            &mut total,
            &mut sink,
        )
        .unwrap();
    assert_eq!(slab.level_slots(&level_y), vec![slot, y_head]);
}
