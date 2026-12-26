use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_orderbook::{OrderRecord, OrderSlab, PriorityLevelQueue};

fn queue_with_priority() -> (PriorityLevelQueue, OrderSlab) {
    let mut queue = PriorityLevelQueue::new();
    let mut slab = OrderSlab::new();
    let mut total = Sz(0);
    queue
        .insert_resting(
            &mut slab,
            OrderRecord {
                oid: 7,
                user: [0; 20],
                side: Side::Bid,
                limit_px: Px(100),
                sz: Sz(1),
                orig_sz: Sz(1),
                reduce_only: false,
                timestamp: 1_000,
                tif: None,
                cloid: None,
                builder: None,
                prev: None,
                next: None,
                peer_oid: None,
                parent_oid: None,
                child_oids: vec![],
            },
            Some(5),
            1_000,
            0,
            &mut total,
            &mut vec![],
            &mut NoopOverflowSink,
        )
        .unwrap();
    (queue, slab)
}

#[test]
fn huge_or_invalid_window_expires_nothing() {
    // 1e308 * 1000.0 overflows to infinity; that used to become a zero
    // delay and expire the priority order immediately.
    for window in [1e308, f64::INFINITY, f64::NAN, -1.0] {
        let (mut queue, slab) = queue_with_priority();
        queue.expire_priority(&slab, 2_000, window);
        assert_eq!(queue.priority_orders.len(), 1, "window {window}");
        assert_eq!(queue.priority_ring.len(), 1, "window {window}");
    }
}

#[test]
fn ordinary_and_zero_windows_still_expire() {
    let (mut queue, slab) = queue_with_priority();
    queue.expire_priority(&slab, 1_399, 0.4);
    assert_eq!(queue.priority_orders.len(), 1);
    queue.expire_priority(&slab, 1_400, 0.4);
    assert!(queue.priority_orders.is_empty());
    assert!(queue.priority_ring.is_empty());

    let (mut queue, slab) = queue_with_priority();
    queue.expire_priority(&slab, 1_000, 0.0);
    assert!(queue.priority_orders.is_empty());
}
