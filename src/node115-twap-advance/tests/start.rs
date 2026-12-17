use node115_twap_advance::{Moment, Outcome, Tracker, advance, start};

#[test]
fn replace_after_promotion_and_advance() {
    let mut t = Tracker::default();
    let user = std::array::from_fn(|i| i as u8);
    let first = Moment::new(719163, 86399, 123).unwrap();
    let next = Moment::new(719164, 29, 123).unwrap();
    for id in 0..65 {
        start(&mut t, user, id, 1, 0., next);
    }
    start(&mut t, user, 64, u64::MAX, 60., first);
    assert_eq!(t.queue.len(), 66);
    let head = t.queue.pop().unwrap().0;
    assert_eq!(head.user, user);
    assert_eq!(head.order_id, 64);
    assert_eq!((head.days, head.seconds, head.nanos), first.fields());
    assert_eq!(t.users[&user].len(), 65);
    let order = &t.users[&user][&64];
    assert_eq!((order.total, order.filled, order.counter), (u64::MAX, 0, 1));
    assert_eq!((order.duration, order.due), (60., first));
    assert_eq!(advance(&mut t, user, 64, next), Outcome::Rescheduled);
    assert_eq!(t.users[&user][&64].due, next);
    assert_eq!(t.users[&user][&64].counter, 2);
    for id in (0..65).chain([64]) {
        assert_eq!(t.queue.pop().unwrap().0.order_id, id);
    }
    assert!(t.queue.is_empty());
}

#[test]
fn initial_step_counts_toward_finish() {
    let mut t = Tracker::default();
    let due = Moment::new(1, 0, 0).unwrap();
    for (i, duration) in [59.999, 60.].into_iter().enumerate() {
        let user = [i as u8; 20];
        start(&mut t, user, u64::MAX, 3, duration, due);
        assert_eq!(t.queue.pop().unwrap().0.user, user);
        let expected = if i == 0 {
            Outcome::Finish
        } else {
            Outcome::Rescheduled
        };
        assert_eq!(advance(&mut t, user, u64::MAX, due), expected);
    }
    assert_eq!(t.users.len(), 2);
    assert_eq!(t.queue.len(), 1);
}
