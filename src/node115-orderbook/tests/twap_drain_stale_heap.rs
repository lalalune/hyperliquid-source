use node115_assets::pdi::Side;
use node115_assets::qtys::Sz;
use node115_orderbook::{ActiveTwap, TwapEngine, twap_advance};

fn user() -> [u8; 20] {
    [4; 20]
}

fn add(engine: &mut TwapEngine, due_seconds: u32) {
    engine.add_twap(
        ActiveTwap {
            twap_id: 500,
            user: user(),
            side: Side::Bid,
            reduce_only: false,
            randomize: false,
            tick: 10,
        },
        Sz(20),
        60.0,
        twap_advance::Moment::new(739_000, due_seconds, 0).unwrap(),
    );
}

fn at(seconds: u32) -> twap_advance::Moment {
    twap_advance::Moment::new(739_000, seconds, 0).unwrap()
}

#[test]
fn cancelled_twap_heap_entry_does_not_resurrect_on_id_reuse() {
    let mut engine = TwapEngine::new();
    add(&mut engine, 100);
    assert!(engine.cancel_twap(user(), 500).is_some());

    // Same (user, id), due much later. The cancelled order's heap entry
    // is still queued at t=100 and must not drain the new TWAP early.
    add(&mut engine, 1_000);
    assert!(engine.drain_due(at(100)).is_empty());
    assert!(engine.drain_due(at(999)).is_empty());
    assert_eq!(engine.drain_due(at(1_000)), vec![(user(), 500)]);
    assert!(engine.drain_due(at(1_000)).is_empty());
}

#[test]
fn repeated_start_drains_once() {
    let mut engine = TwapEngine::new();
    add(&mut engine, 100);
    add(&mut engine, 100);
    assert_eq!(engine.drain_due(at(100)), vec![(user(), 500)]);
}
