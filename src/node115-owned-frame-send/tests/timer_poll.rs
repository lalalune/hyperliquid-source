use node115_owned_frame_send::*;

#[test]
fn cascade() {
    for n in 0..=63 {
        for delta in [0, 1, 31, 62, 63, 64, 65, 126, 127] {
            let due = 64 + (1u64 << n).saturating_sub(1) + delta;
            let mut q = TimerQueue::new(0);
            let mut e = TimerRecord::new(64, None);
            e.state = due;
            q.place(1, 1, e);
            assert!(q.poll_due(63).unwrap().is_none());
            let fired = q.poll_due(64).unwrap();
            let (level, slot, state, registered) = if let Some(e) = fired {
                (6, 0, e.state, e.registered)
            } else {
                let next = q.next_expiry().unwrap().unwrap();
                let e = q.slot(next.level, next.slot).front().unwrap();
                (next.level, next.slot, e.state, e.registered)
            };
            println!("pollrow {due} {level} {slot} {state} {registered}");
        }
    }
}

#[test]
fn drain_in_order_then_advance() {
    let mut q = TimerQueue::new(0);
    for tick in [64, 67, 63, 65] {
        q.place(1, 1, TimerRecord::new(tick, None));
    }
    let first = q.poll_due(70).unwrap().unwrap();
    assert_eq!(first.state, u64::MAX - 1);
    assert_eq!(q.elapsed(), 64);
    assert_eq!(q.next_expiry().unwrap().unwrap().tick, 64);
    for tick in [64, 65, 67] {
        assert!(q.poll_due(70).unwrap().is_some());
        assert_eq!(q.elapsed(), tick);
    }
    assert!(q.poll_due(70).unwrap().is_none());
    assert_eq!(q.elapsed(), 70);
    assert!(matches!(q.poll_due(69), Err(PollError::Backwards)));
    for invalid in [u64::MAX - 1, u64::MAX] {
        let mut q = TimerQueue::new(0);
        q.place(0, 1, TimerRecord::new(invalid, None));
        assert!(matches!(q.poll_due(1), Err(PollError::Reserved)));
    }
}
