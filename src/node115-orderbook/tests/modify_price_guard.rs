use node115_assets::pdi::Side;
use node115_assets::qtys::{OverflowKind, Px, RecordingOverflowSink, Sz};
use node115_orderbook::{LevelDiffEvent, OrderRecord, OrderSlab, PriorityLevelQueue};

const SIGN: u64 = 1 << 63;
/// Book `asset`; only carried into the diff records.
const ASSET: u64 = 0;

fn order(px: u64) -> OrderRecord {
    OrderRecord {
        oid: 7,
        user: [3; 20],
        side: Side::Bid,
        limit_px: Px(px),
        sz: Sz(10),
        orig_sz: Sz(10),
        reduce_only: false,
        timestamp: 1,
        tif: None,
        cloid: None,
        prev: None,
        next: None,
        peer_oid: None,
        parent_oid: None,
        child_oids: Vec::new(),
        builder: None,
    }
}

fn modification(px: u64) -> LevelDiffEvent {
    LevelDiffEvent::OrderSizeModified {
        oid: 7,
        user: [3; 20],
        side: Side::Bid,
        px: Px(px),
        old_sz: Sz(10),
        new_sz: Sz(6),
        asset: ASSET,
    }
}

#[test]
fn present_level_bypasses_sign_check_even_on_total_borrow() {
    let mut queue = PriorityLevelQueue::new();
    let mut slab = OrderSlab::new();
    let mut total = Sz::ZERO;
    let mut sink = RecordingOverflowSink::default();
    let mut diffs = Vec::new();
    let slot = queue
        .insert_resting(
            &mut slab,
            order(1),
            None,
            1,
            ASSET,
            &mut total,
            &mut diffs,
            &mut sink,
        )
        .unwrap();
    diffs.clear();
    // Inject inconsistent state after admission to isolate the modify path.
    slab.get_mut(slot).unwrap().limit_px = Px(SIGN);
    total = Sz(9);
    queue.level.total_sz = Sz(13);

    assert_eq!(
        queue.modify_order_sz(&mut slab, slot, Sz(6), ASSET, &mut total, &mut diffs, &mut sink),
        Ok(true)
    );
    assert_eq!(slab.get(slot).unwrap().sz, Sz(6));
    assert_eq!(diffs, [modification(SIGN)]);
    assert_eq!(sink.events, [OverflowKind::UnsignedSub]);
    assert_eq!(total, Sz(6));
    assert_eq!(queue.level.total_sz, Sz(9));
}

#[test]
fn absent_level_checks_sign_after_record_diff_and_total() {
    for px in [SIGN - 1, SIGN] {
        let mut rec = order(px);
        let mut total = Sz(14);
        let mut diffs = Vec::new();
        let mut sink = RecordingOverflowSink::default();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rec.modify_sz(Sz(6), ASSET, &mut total, None, &mut diffs, &mut sink)
        }));
        if px == SIGN {
            assert!(result.is_err());
        } else {
            assert!(result.unwrap());
        }
        assert_eq!(rec.sz, Sz(6));
        assert_eq!(diffs, [modification(px)]);
        assert_eq!(total, Sz(10));
        assert!(sink.events.is_empty());
    }
}

#[test]
fn unchanged_size_skips_sign_check_and_arithmetic_without_level() {
    let mut rec = order(SIGN);
    let mut total = Sz(1);
    let mut diffs = Vec::new();
    let mut sink = RecordingOverflowSink::default();
    assert!(!rec.modify_sz(Sz(10), ASSET, &mut total, None, &mut diffs, &mut sink));
    assert_eq!(rec, order(SIGN));
    assert_eq!(total, Sz(1));
    assert!(diffs.is_empty());
    assert!(sink.events.is_empty());
}
