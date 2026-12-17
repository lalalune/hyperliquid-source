use node115_owned_frame_send::*;
use std::{cell::Cell, sync::Mutex};

fn queued() -> (Mutex<TimerDriver>, TimerHandle) {
    let driver = Mutex::new(TimerDriver {
        queue: TimerQueue::new(0),
        cached_tick: 0,
    });
    let mut entry = TimerRecord::new(63, None);
    entry.result = 1;
    let id = entry.track();
    arm_timer(&driver, entry, 63, false, &|| {});
    arm_timer(&driver, TimerRecord::new(63, None), 63, false, &|| {});
    (driver, id)
}

#[test]
fn reset_routes() {
    for tick in [62, 63, 64, 4096, u64::MAX - 2] {
        let (driver, id) = queued();
        let calls = Cell::new(0);
        assert!(
            reset_linked_timer(&driver, &id, tick, false, &|| calls.set(calls.get() + 1))
                .unwrap()
                .is_none()
        );
        let mut guard = driver.lock().unwrap();
        let q = &mut guard.queue;
        let bucket = q.slot(0, 63);
        let head = bucket.front().unwrap();
        println!(
            "route {tick} {} {} {} {} {}",
            calls.get(),
            bucket.len(),
            head.result,
            head.registered,
            head.state
        );
        assert_eq!(calls.get(), u8::from(tick < 63));
        assert_eq!(head.result, u8::from(tick >= 63));
        assert_eq!(head.registered, 63);
        assert_eq!(head.state, tick.max(63));
        let first = q.poll_due(63).unwrap().unwrap();
        assert_eq!(first.result, u8::from(tick <= 63));
        if tick > 63 {
            assert!(q.poll_due(63).unwrap().is_none());
            drop(guard);
            let removed = cancel_timer(&driver, &id).unwrap();
            assert_eq!(removed.registered, tick);
        }
    }
}

#[test]
fn shorten_after_extension_and_pending_reset() {
    let (driver, id) = queued();
    reset_linked_timer(&driver, &id, 4096, false, &|| panic!()).unwrap();
    let count = Cell::new(0);
    reset_linked_timer(&driver, &id, 65, false, &|| count.set(count.get() + 1)).unwrap();
    assert_eq!(count.get(), 1);
    assert_eq!(driver.lock().unwrap().queue.slot(1, 1)[0].registered, 65);
    let (driver, _) = queued();
    let mut third = TimerRecord::new(63, None);
    let id = third.track();
    arm_timer(&driver, third, 63, false, &|| {});
    driver.lock().unwrap().queue.poll_due(63).unwrap().unwrap();
    reset_linked_timer(&driver, &id, 64, false, &|| {}).unwrap();
    assert_eq!(
        driver
            .lock()
            .unwrap()
            .queue
            .poll_due(64)
            .unwrap()
            .unwrap()
            .result,
        0
    );
    assert_eq!(cancel_timer(&driver, &id).unwrap().registered, 64);
    assert!(matches!(
        reset_linked_timer(&driver, &id, 65, false, &|| {}),
        Err(NotQueued)
    ));
}

#[test]
fn shutdown_is_only_sampled_on_slow_path() {
    let (driver, id) = queued();
    assert!(
        reset_linked_timer(&driver, &id, 64, true, &|| panic!())
            .unwrap()
            .is_none()
    );
    let entry = reset_linked_timer(&driver, &id, 63, true, &|| panic!())
        .unwrap()
        .unwrap();
    assert_eq!((entry.result, entry.state), (1, u64::MAX));
    assert_eq!(driver.lock().unwrap().queue.slot(0, 63).len(), 1);
}
