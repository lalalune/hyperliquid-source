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
fn unlink_with_the_wrong_level_is_rejected_without_mutation() {
    // Two levels, one order each. Unlinking the first order through the
    // second level must fail atomically instead of rewriting the second
    // level's head/tail and totals for an order it never held.
    let mut slab = OrderSlab::default();
    let mut level_a = Level::default();
    let mut level_b = Level::default();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();
    let s0 = slab
        .insert_and_link(make_record(1, 100, 50), &mut level_a, None, &mut total, &mut sink)
        .unwrap();
    let s1 = slab
        .insert_and_link(make_record(2, 101, 30), &mut level_b, None, &mut total, &mut sink)
        .unwrap();
    let (a_before, b_before) = (level_a.clone(), level_b.clone());

    assert_eq!(
        slab.unlink(s0, Some(&mut level_b), &mut total, &mut sink),
        Err(SlabError::MissingNeighbour(s0))
    );
    assert_eq!(slab.len(), 2);
    assert!(slab.get(s0).is_some() && slab.get(s1).is_some());
    assert_eq!(total, Sz(80));
    assert_eq!(level_a, a_before);
    assert_eq!(level_b, b_before);

    // The correct level still unlinks it.
    let res = slab
        .unlink(s0, Some(&mut level_a), &mut total, &mut sink)
        .unwrap();
    assert!(res.is_some_and(|r| r.level_emptied));
    assert_eq!(slab.len(), 1);
    assert_eq!(total, Sz(30));
}
