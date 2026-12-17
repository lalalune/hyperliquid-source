use node115_owned_frame_send::*;

#[test]
fn insert_cases() {
    for elapsed in [0, 63, 4095, (1 << 36) - 1, u64::MAX - 100] {
        for tick in [
            0,
            1,
            63,
            64,
            65,
            4095,
            4096,
            1 << 18,
            1 << 24,
            1 << 30,
            1 << 36,
            u64::MAX - 2,
            u64::MAX - 1,
            elapsed,
            elapsed + 1,
        ] {
            let mut queue = TimerQueue::new(elapsed);
            let mut entry = TimerRecord::new(tick, None);
            entry.registered = 42;
            let (level, slot, returned, registered) = match queue.insert_timer(entry) {
                Ok(value) => {
                    let mut found = None;
                    for i in 0..6 {
                        for j in 0..64 {
                            if let Some(t) = queue.slot(i, j).front() {
                                assert!(found.replace((i, j, value, t.registered)).is_none());
                                assert_eq!(t.state, tick);
                            }
                        }
                    }
                    found.unwrap()
                }
                Err(t) => {
                    assert_eq!(queue.next_expiry().unwrap(), None);
                    (6, 64, t.state, t.registered)
                }
            };
            println!("insertrow {elapsed} {tick} {level} {slot} {returned} {registered}");
        }
    }
}

#[test]
#[should_panic(expected = "Timer already fired")]
fn fired_is_invalid() {
    let _ = TimerQueue::new(0).insert_timer(TimerRecord::new(u64::MAX, None));
}

#[test]
fn shared_bucket_to_driver() {
    let mut queue = TimerQueue::new(63);
    for tick in [65, 64, 65] {
        assert_eq!(
            queue.insert_timer(TimerRecord::new(tick, None)).ok(),
            Some(tick)
        );
    }
    assert_eq!(queue.slot(1, 1).len(), 3);
    assert_eq!(queue.poll_due(64).unwrap().unwrap().state, u64::MAX - 1);
    assert!(queue.poll_due(64).unwrap().is_none());
    assert_eq!(queue.slot(0, 1).len(), 2);
    let driver = std::sync::Mutex::new(TimerDriver {
        queue,
        cached_tick: 65,
    });
    let mut done = vec![];
    process_timers(&driver, 65, &mut done).unwrap();
    assert_eq!(done.len(), 2);
    assert!(
        done.iter()
            .all(|t| t.state == u64::MAX && t.registered == u64::MAX)
    );
    assert_eq!(driver.lock().unwrap().cached_tick, 0);
}
