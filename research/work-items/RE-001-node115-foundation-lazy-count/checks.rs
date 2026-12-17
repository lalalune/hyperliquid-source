use rate::lock_id::LockId;
use std::{cell::Cell, panic::catch_unwind};

#[test]
fn bypass_and_admission_preserve_count_after_one_call() {
    let mut id = LockId::new("log_state".to_owned());
    for tracked in [false, true] {
        id.deadlock_detection = tracked;
        let calls = Cell::new(0);
        let result = id.track_admitted(
            || {
                assert_eq!(id.is_held(), tracked);
                calls.set(calls.get() + 1);
                (0, u64::MAX)
            },
            true,
            || panic!("worker check on allowed caller"),
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(result, (0, u64::MAX));
        assert!(!id.is_held());
    }
}

#[test]
fn release_on_unwind_before_and_during_operation() {
    struct Capture<'a>(&'a Cell<u32>);
    impl Drop for Capture<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    let mut id = LockId::new("crit_msg_state".to_owned());
    id.deadlock_detection = true;
    for during in [false, true] {
        let drops = Cell::new(0);
        let entered = Cell::new(false);
        let unwind = catch_unwind(std::panic::AssertUnwindSafe(|| {
            let owned = Capture(&drops);
            id.track_admitted(
                || {
                    entered.set(true);
                    assert!(id.is_held());
                    drop(owned);
                    panic!("in operation")
                },
                false,
                || {
                    assert!(id.is_held());
                    assert!(during, "before operation");
                    false
                },
            )
        }));
        assert!(unwind.is_err());
        assert_eq!(entered.get(), during);
        assert_eq!(drops.get(), 1);
        assert!(LockId::held_locks().is_empty());
    }
}
