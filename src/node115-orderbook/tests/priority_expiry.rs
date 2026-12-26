use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::mid_market_order_builder::PackedTime;
use node115_orderbook::{
    LevelDiffEvent, OrderRecord, OrderSlab, PriorityLevelQueue, SlabError, UnlinkResult,
};

/// Book `asset`; only carried into the diff records.
const ASSET: u64 = 0;

#[derive(Default)]
struct Orders {
    queue: PriorityLevelQueue,
    slab: OrderSlab,
    total: Sz,
}

impl Orders {
    fn order(oid: u64, timestamp: u64) -> OrderRecord {
        OrderRecord {
            oid,
            user: [0; 20],
            side: Side::Bid,
            limit_px: Px(1),
            sz: Sz(1),
            orig_sz: Sz(1),
            reduce_only: false,
            timestamp,
            tif: None,
            cloid: None,
            prev: None,
            next: None,
            peer_oid: None,
            parent_oid: None,
            child_oids: vec![],
            builder: None,
        }
    }

    fn add(&mut self, oid: u64, priority: Option<u32>, timestamp: u64) -> usize {
        let order = Self::order(oid, timestamp);
        self.queue
            .insert_resting(
                &mut self.slab,
                order,
                priority,
                timestamp,
                ASSET,
                &mut self.total,
                &mut vec![],
                &mut RecordingOverflowSink::default(),
            )
            .unwrap()
    }

    fn expire(&mut self, now: u64, seconds: f64) {
        self.queue.expire_priority(&self.slab, now, seconds);
    }
}

#[test]
fn later_bid_cannot_jump_expired_prefix() {
    let mut book = Orders::default();
    let expired = book.add(10, Some(4), 100);
    book.add(11, Some(9), 101);
    let equal = book.add(12, Some(4), 102);
    book.add(13, Some(1), 103);
    book.expire(109, 0.0095);
    assert_eq!(book.queue.priority_orders.len(), 4);
    book.expire(110, 0.0095);
    let new = book.add(14, Some(10), 110);
    assert_eq!(book.slab.get(new).unwrap().prev, Some(expired));
    assert_eq!(book.slab.get(new).unwrap().next, Some(equal));
    assert_eq!(book.queue.priority_ring.front().unwrap().oid, 11);
    assert_eq!(book.queue.priority_orders.len(), 3);
}

#[test]
fn cancelled_key_does_not_drain_live_prefix() {
    let mut book = Orders::default();
    let cancelled = book.add(1, Some(1), 5);
    book.add(2, Some(2), 6);
    book.queue
        .remove_order(
            &mut book.slab,
            cancelled,
            Some(1),
            ASSET,
            &mut book.total,
            &mut vec![],
            &mut RecordingOverflowSink::default(),
        )
        .unwrap();
    for bad in [cancelled, usize::MAX] {
        book.queue.level.cursor = Some(bad);
        book.expire(15, 0.01);
        assert_eq!(book.queue.level.cursor, None);
        assert_eq!(book.queue.priority_ring.len(), 1);
        assert_eq!(book.queue.priority_orders.len(), 1);
    }
}

#[test]
fn cursor_advance_resets_even_fresh_priority_without_unlinking() {
    let mut book = Orders::default();
    let first = book.add(1, None, 20);
    book.add(2, None, 21);
    let fresh = book.add(3, None, 22);
    book.add(4, Some(8), 23);
    book.expire(29, 0.01);
    assert_eq!(book.queue.level.cursor, Some(first));
    assert_eq!(book.queue.priority_orders.len(), 1);
    book.expire(31, 0.01);
    assert_eq!(book.queue.level.cursor, Some(fresh));
    assert!(book.queue.priority_orders.is_empty());
    assert!(book.queue.priority_ring.is_empty());
    assert_eq!(book.queue.level.order_count, 4);
    assert_eq!(book.queue.level.total_sz, Sz(4));
    let next = book.add(5, Some(9), 31);
    assert_eq!(book.slab.get(next).unwrap().next, Some(fresh));
}

#[test]
fn deadline_does_not_wrap_and_nonfinite_window_is_zero() {
    for priority in [None, Some(1)] {
        let mut book = Orders::default();
        book.add(1, priority, 10);
        let original = book.queue.clone();
        book.expire(10, 2.0e16);
        assert_eq!(book.queue, original);
        book.expire(10, f64::INFINITY);
        assert!(book.queue.level.cursor.is_none());
        assert!(book.queue.priority_ring.is_empty());
        assert!(book.queue.priority_orders.is_empty());
    }
}

#[test]
fn insertion_expires_before_splicing_and_keeps_both_samples() {
    // 1970-01-01 00:00:01.400 UTC, with a one-nanosecond boundary control.
    for (nanos, now_ms, due) in [(399_999_999, 1399, false), (400_000_000, 1400, true)] {
        for priority in [None, Some(9)] {
            let mut book = Orders::default();
            let old = book.add(1, Some(1), 1000);
            let now = PackedTime {
                year_ordinal: (1970 << 13) | 0x1a,
                seconds: 1,
                nanos,
            };
            let slot = book
                .queue
                .insert_resting_at(
                    &mut book.slab,
                    Orders::order(2, 1350),
                    priority,
                    now,
                    0.4,
                    ASSET,
                    &mut book.total,
                    &mut vec![],
                    &mut RecordingOverflowSink::default(),
                )
                .unwrap();
            let record = book.slab.get(slot).unwrap();
            assert_eq!(record.timestamp, 1350);
            assert_eq!(record.prev, (due || priority.is_none()).then_some(old));
            assert_eq!(book.queue.priority_ring.iter().any(|e| e.oid == 1), !due);
            if priority.is_some() {
                let entry = book.queue.priority_ring.back().unwrap();
                assert_eq!((entry.oid, entry.timestamp), (2, now_ms));
                book.expire(now_ms + 399, 0.4);
                assert_eq!(book.queue.priority_ring.front().unwrap().oid, 2);
            } else {
                book.expire(1750, 0.4);
                assert_eq!(book.queue.level.cursor, None);
            }
        }
    }
}

#[test]
fn rejected_price_does_not_expire_the_level() {
    let mut book = Orders::default();
    book.add(1, Some(1), 0);
    let before = book.queue.clone();
    let mut order = Orders::order(2, 0);
    order.limit_px = Px(1 << 63);
    let mut diffs = vec![];
    let result = book.queue.insert_resting_at(
        &mut book.slab,
        order,
        None,
        PackedTime {
            year_ordinal: (1970 << 13) | 0x1a,
            seconds: 1,
            nanos: 0,
        },
        0.0,
        ASSET,
        &mut book.total,
        &mut diffs,
        &mut RecordingOverflowSink::default(),
    );
    assert_eq!(result, Err(node115_orderbook::SlabError::NegativePriceKey));
    assert_eq!(book.queue, before);
    assert!(diffs.is_empty());
}

fn clock(nanos: u32) -> PackedTime {
    PackedTime {
        year_ordinal: (1970 << 13) | 0x1a,
        seconds: 1,
        nanos,
    }
}

impl Orders {
    fn cancel(
        &mut self,
        slot: usize,
        priority: Option<u32>,
        nanos: u32,
        diffs: &mut Vec<LevelDiffEvent>,
    ) -> Result<Option<UnlinkResult>, SlabError> {
        self.queue.remove_order_at(
            &mut self.slab,
            slot,
            priority,
            clock(nanos),
            0.4,
            ASSET,
            &mut self.total,
            diffs,
            &mut RecordingOverflowSink::default(),
        )
    }
}

#[test]
fn cancel_at_deadline_protects_fresh_predecessor_across_ordinary_replacement() {
    for (nanos, due) in [(399_999_999, false), (400_000_000, true)] {
        let mut book = Orders::default();
        let old = book.add(1, Some(1), 1000);
        book.add(2, Some(5), 1200);
        let mut diffs = vec![];
        book.cancel(old, Some(1), nanos, &mut diffs)
            .unwrap()
            .unwrap();

        // The modify arm at 0x2c277b1 clears the replacement priority tag.
        // At 1400 ms an early cancellation leaves a stale key, whereas
        // cancellation at the deadline already drained the live prefix.
        for (oid, priority) in [(3, None), (4, Some(9))] {
            book.queue
                .insert_resting_at(
                    &mut book.slab,
                    Orders::order(oid, 1400),
                    priority,
                    clock(400_000_000),
                    0.4,
                    ASSET,
                    &mut book.total,
                    &mut diffs,
                    &mut RecordingOverflowSink::default(),
                )
                .unwrap();
        }
        let order: Vec<_> = book
            .slab
            .level_slots(&book.queue.level)
            .into_iter()
            .map(|slot| book.slab.get(slot).unwrap().oid)
            .collect();
        assert_eq!(order, if due { [2, 4, 3] } else { [4, 2, 3] });
        assert_eq!(book.queue.level.cursor, Some(old));
        assert_eq!(book.total, Sz(3));
        assert!(matches!(diffs.as_slice(), [
            LevelDiffEvent::OrderRemoved { oid: 1, .. },
            LevelDiffEvent::OrderInserted { oid: 3, insert_before_oid: None, .. },
            LevelDiffEvent::OrderInserted { oid: 4, insert_before_oid: Some(before), .. },
        ] if *before == if due { 3 } else { 2 }));
    }
}

#[test]
fn cancel_ages_ordinary_cursor_before_unlink_but_size_change_does_not() {
    let mut book = Orders::default();
    let old = book.add(1, None, 1000);
    let next = book.add(2, None, 1100);
    book.add(3, Some(5), 1200);
    let mut diffs = vec![];
    assert!(
        book.queue
            .modify_order_sz(
                &mut book.slab,
                old,
                Sz(2),
                1400,
                &mut book.total,
                &mut diffs,
                &mut RecordingOverflowSink::default(),
            )
            .unwrap()
    );
    assert_eq!(book.queue.level.cursor, Some(old));
    assert_eq!(book.queue.priority_orders.len(), 1);
    assert_eq!(book.queue.priority_ring.len(), 1);
    assert_eq!(book.slab.get(old).unwrap().timestamp, 1000);
    book.cancel(old, None, 400_000_000, &mut diffs)
        .unwrap()
        .unwrap();
    assert_eq!(book.queue.level.cursor, Some(next));
    assert!(book.queue.priority_orders.is_empty());
    assert!(book.queue.priority_ring.is_empty());
    assert_eq!((book.total, book.queue.level.total_sz), (Sz(2), Sz(2)));
}

#[test]
fn cancel_checks_slot_and_price_before_aging() {
    let mut book = Orders::default();
    let vacant = book.add(1, None, 1000);
    let bad = book.add(2, Some(1), 1000);
    let mut diffs = vec![];
    book.cancel(vacant, None, 0, &mut diffs).unwrap().unwrap();
    diffs.clear();
    book.slab.get_mut(bad).unwrap().limit_px = Px(1 << 63);
    let before = book.queue.clone();
    for slot in [vacant, usize::MAX] {
        assert_eq!(book.cancel(slot, None, 400_000_000, &mut diffs), Ok(None));
        assert_eq!(book.queue, before);
    }
    assert_eq!(
        book.cancel(bad, Some(1), 400_000_000, &mut diffs),
        Err(SlabError::NegativePriceKey)
    );
    assert_eq!(book.queue, before);
    assert_eq!(book.slab.len(), 1);
    assert_eq!(book.slab.get(bad).unwrap().oid, 2);
    assert_eq!(book.total, Sz(1));
    assert!(diffs.is_empty());
}

#[test]
fn remove_order_drops_priority_index_even_without_the_priority_tag() {
    // The priority index must not keep naming a removed order's vacant
    // slot: the next priority splice would target that stale slot.
    let mut book = Orders::default();
    let plain = book.add(1, None, 100);
    let prio = book.add(2, Some(5), 100);
    assert_eq!(book.queue.priority_orders.len(), 1);

    // Caller omits the priority tag on removal.
    let removed = book
        .queue
        .remove_order(
            &mut book.slab,
            prio,
            None,
            ASSET,
            &mut book.total,
            &mut vec![],
            &mut RecordingOverflowSink::default(),
        )
        .unwrap();
    assert!(removed.is_some());
    assert!(book.queue.priority_orders.is_empty());

    // A later priority order splices before the plain cursor order,
    // not before the removed order's stale slot.
    let later = book.add(3, Some(5), 101);
    assert_eq!(book.queue.level.head, Some(later));
    assert_eq!(book.slab.get(later).unwrap().next, Some(plain));
    assert_eq!(book.queue.priority_orders.len(), 1);
}
