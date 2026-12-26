use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::{Level, OrderRecord, OrderSlab, SlabError};

fn make_record(oid: u64, sz: u64) -> OrderRecord {
    OrderRecord {
        oid,
        user: [0x11; 20],
        side: Side::Ask,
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
fn append_past_tail_with_successor_is_rejected_without_orphaning_it() {
    let mut slab = OrderSlab::default();
    let mut level = Level::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();

    let s0 = slab
        .insert_and_link(
            make_record(1, 10),
            &mut level,
            None,
            &mut total,
            &mut sink,
        )
        .unwrap();
    let s1 = slab
        .insert_and_link(
            make_record(2, 10),
            &mut level,
            None,
            &mut total,
            &mut sink,
        )
        .unwrap();
    let s2 = slab
        .insert_and_link(
            make_record(3, 10),
            &mut level,
            None,
            &mut total,
            &mut sink,
        )
        .unwrap();
    assert_eq!(slab.level_slots(&level), vec![s0, s1, s2]);

    // Stale tail: level.tail names s1, whose successor s2 is still live.
    // Appending would overwrite s1.next and orphan s2 from the walk
    // while order_count/total_sz still include it.
    level.tail = Some(s1);
    let level_before = level.clone();
    assert_eq!(
        slab.insert_and_link(make_record(4, 5), &mut level, None, &mut total, &mut sink),
        Err(SlabError::MissingNeighbour(s2))
    );
    assert_eq!(slab.len(), 3);
    assert_eq!(total, Sz(30));
    assert_eq!(level, level_before);
    assert_eq!(slab.level_slots(&level), vec![s0, s1, s2]);
}

#[test]
fn splice_before_non_head_with_no_prev_is_rejected_without_orphaning_head() {
    let mut slab = OrderSlab::default();
    let mut level = Level::default();
    let mut other = Level::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();

    let s0 = slab
        .insert_and_link(
            make_record(1, 10),
            &mut level,
            None,
            &mut total,
            &mut sink,
        )
        .unwrap();
    // Head of a different level: prev is None, but it is not this level's head.
    let foreign = slab
        .insert_and_link(
            make_record(2, 10),
            &mut other,
            None,
            &mut total,
            &mut sink,
        )
        .unwrap();
    let level_before = level.clone();

    assert_eq!(
        slab.insert_and_link(
            make_record(3, 5),
            &mut level,
            Some(foreign),
            &mut total,
            &mut sink,
        ),
        Err(SlabError::MissingNeighbour(foreign))
    );
    assert_eq!(slab.len(), 2);
    assert_eq!(total, Sz(20));
    assert_eq!(level, level_before);
    assert_eq!(slab.level_slots(&level), vec![s0]);
}
