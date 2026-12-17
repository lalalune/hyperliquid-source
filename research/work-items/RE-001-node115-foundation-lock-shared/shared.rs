#![forbid(unsafe_code)]
use rate::lock_id::LockId;
use std::panic::catch_unwind;
use std::sync::Arc;

#[test]
fn allocation_probes() {
    assert_eq!(size_of::<rate::Compact>(), 32);
    assert_eq!(size_of::<rate::Large>(), 80);
    assert_eq!(size_of::<rate::Front>(), 160);
    assert_eq!(size_of::<rate::Middle>(), 112);
    assert_eq!(size_of::<rate::Back>(), 80);
    assert_eq!(size_of::<[u8; 5]>(), 5);
}

#[test]
fn shared_capture_unwind() {
    for tracked in [false, true] {
        for extra in [false, true] {
            let mut id = LockId::new("shared".into());
            id.deadlock_detection = tracked;
            let shared = Arc::new((vec![[1u8; 5]; 7], 42u64));
            let weak = Arc::downgrade(&shared);
            let retained = extra.then(|| shared.clone());
            let result = catch_unwind(|| {
                id.worker_scope(
                    move || {
                        drop(shared);
                        panic!("operation")
                    },
                    false,
                    || panic!("query"),
                )
            });
            let expected = if tracked { "query" } else { "operation" };
            assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&expected));
            assert_eq!(weak.strong_count(), usize::from(extra));
            assert!(LockId::held_locks().is_empty());
            drop(retained);
            assert!(weak.upgrade().is_none());
        }
    }
}
