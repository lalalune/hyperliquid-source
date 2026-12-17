use node115_assets::{pdi::Side, qtys::Sz};
use node115_orderbook::{ActiveTwap, TwapEngine, twap_advance::Moment};

fn register(engine: &mut TwapEngine, user: u8, id: u64, due: Moment) {
    engine.add_twap(
        ActiveTwap {
            twap_id: id,
            user: [user; 20],
            side: Side::Bid,
            reduce_only: false,
            randomize: false,
            tick: 1,
        },
        Sz(100),
        90.0,
        due,
    );
}

#[test]
fn inclusive_deadline_and_full_key_order_across_day_boundary() {
    let mut e = TwapEngine::new();
    let now = Moment::new(1, 1, 5).unwrap();
    assert!(e.drain_due(now).is_empty());
    register(&mut e, 0, 1, Moment::new(1, 1, 6).unwrap());
    register(&mut e, 3, 7, now);
    register(&mut e, 2, u64::MAX, now);
    register(&mut e, 2, 0, now);
    register(&mut e, 5, 1, Moment::new(1, 0, 999999999).unwrap());
    register(&mut e, 9, 1, Moment::new(-1, 86399, 999999999).unwrap());
    let batch = e.drain_due(now);
    assert_eq!(
        batch,
        vec![
            ([9; 20], 1),
            ([5; 20], 1),
            ([2; 20], 0),
            ([2; 20], u64::MAX),
            ([3; 20], 7)
        ]
    );
    assert_eq!(e.tracker.queue.len(), 1);
    assert!(e.drain_due(now).is_empty());
    assert_eq!(
        e.drain_due(Moment::new(1, 1, 6).unwrap()),
        vec![([0; 20], 1)]
    );
    assert_eq!(e.meta.len(), 6);
    assert!(
        e.tracker
            .users
            .values()
            .flat_map(|orders| orders.values())
            .all(|o| o.counter == 1 && o.filled == 0)
    );
}

#[test]
fn canceled_heads_are_removed_even_in_future_but_live_future_stops_scan() {
    let mut e = TwapEngine::new();
    let now = Moment::new(2, 0, 0).unwrap();
    for n in 1..=4 {
        register(
            &mut e,
            if n == 1 { 1 } else { 2 },
            n,
            Moment::new(2, n as u32, 0).unwrap(),
        );
    }
    e.cancel_twap([1; 20], 1).unwrap();
    e.cancel_twap([2; 20], 2).unwrap();
    e.cancel_twap([2; 20], 4).unwrap();
    assert!(e.drain_due(now).is_empty());
    assert_eq!(e.tracker.queue.len(), 2);
    assert_eq!(e.tracker.queue.peek().unwrap().0.order_id, 3);
    assert_eq!(
        e.drain_due(Moment::new(2, 3, 0).unwrap()),
        vec![([2; 20], 3)]
    );
    assert!(e.tracker.queue.is_empty());
}

#[test]
fn lookup_uses_membership_without_rechecking_order_time_or_deduplicating() {
    let mut e = TwapEngine::new();
    let now = Moment::new(10, 1, 0).unwrap();
    register(&mut e, 1, 2, now);
    let key = *e.tracker.queue.peek().unwrap();
    e.tracker.queue.push(key);
    e.tracker
        .users
        .get_mut(&[1; 20])
        .unwrap()
        .get_mut(&2)
        .unwrap()
        .due = Moment::new(11, 0, 0).unwrap();
    assert_eq!(e.drain_due(now), vec![([1; 20], 2); 2]);
    assert!(e.tracker.queue.is_empty());
}

#[test]
fn a_rescheduled_slice_cannot_reenter_the_current_batch() {
    use node115_assets::qtys::NoopOverflowSink;
    use node115_orderbook::matching::{Book, UnboundedRiskOracle};
    let mut e = TwapEngine::new();
    let now = Moment::new(11, 60, 0).unwrap();
    register(&mut e, 1, 1, Moment::new(11, 0, 0).unwrap());
    register(&mut e, 2, 2, now);
    let batch = e.drain_due(now);
    assert_eq!(batch, vec![([1; 20], 1), ([2; 20], 2)]);
    assert!(e.tracker.queue.is_empty());
    let mut book = Book::new();
    let mut risk = UnboundedRiskOracle::default();
    for (user, id) in batch {
        assert!(
            e.execute_slice(
                user,
                id,
                id + 5,
                now,
                1700000000000,
                None,
                &mut book,
                &mut risk,
                &mut NoopOverflowSink
            )
            .is_none()
        );
    }
    assert_eq!(e.drain_due(now), vec![([1; 20], 1)]);
    assert_eq!(e.tracker.queue.len(), 1);
    assert_eq!(e.tracker.queue.peek().unwrap().0.seconds, 90);
}
