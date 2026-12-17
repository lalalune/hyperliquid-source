use node115_assets::{pdi::Side, qtys::Sz};
use node115_orderbook::{
    ActiveTwap, TwapEngine,
    twap_advance::{Moment, Outcome, advance},
};

#[test]
fn missing_take_preserves_the_user_created_by_advance() {
    let mut engine = TwapEngine::new();
    let user = [1; 20];
    let now = Moment::new(42, 0, 0).unwrap();
    for inserted_user in [true, false] {
        assert_eq!(
            advance(&mut engine.tracker, user, 10, now),
            Outcome::MissingOrder { inserted_user }
        );
        assert_eq!(engine.cancel_twap(user, 10), None);
        assert!(
            engine
                .tracker
                .users
                .get(&user)
                .is_some_and(|m| m.is_empty())
        );
    }
}

#[test]
fn only_a_successful_last_take_removes_the_user() {
    let mut engine = TwapEngine::new();
    let user = [2; 20];
    let now = Moment::new(42, 0, 0).unwrap();
    for twap_id in [0, u64::MAX] {
        engine.add_twap(
            ActiveTwap {
                user,
                twap_id,
                side: Side::Ask,
                reduce_only: false,
                randomize: false,
                tick: 1,
            },
            Sz(42),
            60.,
            now,
        );
    }
    assert_eq!(engine.cancel_twap(user, 1), None);
    assert_eq!(engine.tracker.users[&user].len(), 2);
    assert_eq!(engine.cancel_twap(user, 0).unwrap().twap_id, 0);
    assert_eq!(engine.cancel_twap(user, 0), None);
    assert_eq!(engine.tracker.users[&user].len(), 1);
    assert_eq!(
        engine.cancel_twap(user, u64::MAX).unwrap().twap_id,
        u64::MAX
    );
    assert!(!engine.tracker.users.contains_key(&user));
    assert!(engine.meta.is_empty());
    assert_eq!(engine.tracker.queue.len(), 2);
    assert!(engine.drain_due(now).is_empty());
    assert!(engine.tracker.queue.is_empty());
}
