#![forbid(unsafe_code)]
use rate::lock_id::{LockId, LockLocation};
use std::panic::catch_unwind;

fn main() {
    assert_eq!(size_of::<LockLocation>(), 56);
    assert_eq!(
        (isize::MAX as usize) / size_of::<LockLocation>(),
        0x249249249249249
    );
    let mut id = LockId::new("snapshot".into());
    id.deadlock_detection = true;
    let first = id.identity();
    let line = line!() + 1;
    id.worker_scope(
        || {
            let outer = LockId::held_locks();
            assert_eq!(outer.len(), 1);
            assert_eq!(outer[0].id, first);
            assert_eq!(outer[0].call_location.line, line);
            let inner = catch_unwind(|| {
                id.worker_scope(
                    || {
                        let held = LockId::held_locks();
                        assert_eq!(held.len(), 2);
                        assert!(held.iter().all(|row| row.id == first));
                        assert_ne!(held[0].call_location, held[1].call_location);
                        panic!("unwind the inner scope");
                    },
                    false,
                    || true,
                )
            });
            assert_eq!(
                inner.unwrap_err().downcast_ref::<&str>(),
                Some(&"unwind the inner scope")
            );
            assert_eq!(LockId::held_locks(), outer);
        },
        true,
        || panic!("unexpected worker query"),
    );
    assert!(LockId::held_locks().is_empty());
    println!("Recursive worker unwind restored the outer stack and final release emptied it.");
}
