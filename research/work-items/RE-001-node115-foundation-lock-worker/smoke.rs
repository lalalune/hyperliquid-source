// Run only the independently built code, with an isolated worker pool.
use rate::lock_id::LockId;

fn main() {
    let mut lock = LockId::new("worker-test".to_owned());
    lock.deadlock_detection = true;
    let probe = || rayon_core::current_thread_index().is_some();
    let run = || {
        assert!(lock.is_held());
        rayon_core::current_thread_index()
    };
    assert_eq!(lock.worker_scope(run, false, probe), None);
    assert!(!lock.is_held());
    let pool = rayon_core::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    pool.install(|| {
        assert_eq!(lock.worker_scope(run, true, probe), Some(0));
        assert!(!lock.is_held());
        for _ in 0..4 {
            assert_eq!(lock.worker_scope(run, false, probe), Some(0));
            assert!(!lock.is_held());
        }
    });
    assert!(LockId::held_locks().is_empty());
}
