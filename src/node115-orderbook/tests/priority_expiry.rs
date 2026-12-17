use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::{OrderRecord, OrderSlab, PriorityLevelQueue};

/// Book `asset`; only carried into the diff records.
const ASSET: u64 = 0;

#[derive(Default)]
struct Orders {
    queue: PriorityLevelQueue,
    slab: OrderSlab,
    total: Sz,
}

impl Orders {
    fn add(&mut self, oid: u64, priority: Option<u32>, timestamp: u64) -> usize {
        let order = OrderRecord {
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
        };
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
