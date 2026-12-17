#![forbid(unsafe_code)]
use rate::lock_id::LockId;
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};

struct Capture<'a>(&'a Cell<usize>, &'a Cell<usize>);

impl Drop for Capture<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
        self.1.set(LockId::held_locks().len());
    }
}

#[test]
fn capture_is_dropped_once_at_the_expected_depth() {
    for tracked in [false, true] {
        for failure in ["none", "query", "operation"] {
            let mut id = LockId::new("owned".into());
            id.deadlock_detection = tracked;
            let drops = Cell::new(0);
            let depth = Cell::new(usize::MAX);
            let queried = Cell::new(false);
            let called = Cell::new(false);
            let capture = Capture(&drops, &depth);
            let result = catch_unwind(AssertUnwindSafe(|| {
                id.worker_scope(
                    || {
                        let _owner = capture;
                        called.set(true);
                        if failure == "operation" {
                            panic!("operation");
                        }
                        [17_u64; 4]
                    },
                    false,
                    || {
                        queried.set(true);
                        if failure == "query" {
                            panic!("query");
                        }
                        false
                    },
                )
            }));
            let failed_before_call = tracked && failure == "query";
            assert_eq!(queried.get(), tracked);
            assert_eq!(called.get(), !failed_before_call);
            assert_eq!(drops.get(), 1);
            assert_eq!(depth.get(), usize::from(tracked && !failed_before_call));
            assert!(LockId::held_locks().is_empty());
            if failed_before_call || failure == "operation" {
                assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&failure));
            } else {
                assert_eq!(result.unwrap(), [17; 4]);
            }
        }
    }
}
