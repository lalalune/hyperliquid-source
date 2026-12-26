use node115_assets::{pdi::Side, qtys::Sz};
use node115_orderbook::{ActiveTwap, TwapEngine, twap_advance::Moment};

fn register(engine: &mut TwapEngine, user: u8, id: u64) {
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
        Moment::new(1, 1, 0).unwrap(),
    );
}

#[test]
fn cancel_cleans_meta_when_tracker_order_is_already_gone() {
    let mut engine = TwapEngine::new();
    register(&mut engine, 1, 7);
    // Tracker half diverged: the order (then the whole user) is gone,
    // leaving only the meta entry, which execute_slice cannot run.
    engine.tracker.users.get_mut(&[1; 20]).unwrap().remove(&7);
    let cancelled = engine.cancel_twap([1; 20], 7).expect("meta entry returned");
    assert_eq!(cancelled.twap_id, 7);
    assert!(engine.meta.is_empty());
    assert!(engine.tracker.users.is_empty());

    register(&mut engine, 1, 8);
    engine.tracker.users.clear();
    assert_eq!(
        engine.cancel_twap([1; 20], 8).map(|active| active.twap_id),
        Some(8)
    );
    assert!(engine.meta.is_empty());
}

#[test]
fn cancel_still_removes_both_halves_of_a_live_twap() {
    let mut engine = TwapEngine::new();
    register(&mut engine, 2, 3);
    assert_eq!(
        engine.cancel_twap([2; 20], 3).map(|active| active.twap_id),
        Some(3)
    );
    assert!(engine.meta.is_empty());
    assert!(engine.tracker.users.is_empty());
    assert!(engine.cancel_twap([2; 20], 3).is_none());
}
