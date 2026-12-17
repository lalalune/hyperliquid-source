use node115_base::lazy_mutex::LazyLockId;
use node115_base::lock_id::{LockId, LockIdentity, LockLocation, LockOrderingViolation};
use std::panic::catch_unwind;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn constructor_captures_caller_and_assigns_distinct_identities_to_the_same_name() {
    let line = line!() + 1;
    let [a, b] = [(); 2].map(|_| LockId::new("shared".to_owned()));
    let key = a.identity();
    assert_eq!(key.location.line, line);
    assert_eq!(key.location.fln, file!());
    assert_eq!(key.location, b.identity().location);
    assert_ne!(key.serial, b.identity().serial);
    assert!(!a.deadlock_detection);
    a.with_tracking(|recursive, issues| {
        assert!(!recursive && issues.is_empty());
        assert!(!a.is_held());
        assert!(LockId::held_locks().is_empty());
    });
    assert_eq!(
        format!("{key:?}"),
        format!("Id(shared, {}, {:?})", key.serial, key.location)
    );
    drop(a);
    assert!(format!("{key:?}").starts_with(&format!("Id(unknown({}), ", key.serial)));
    assert!(format!("{:?}", b.identity()).starts_with("Id(shared, "));
    assert_eq!(size_of::<LockIdentity>(), 32);
    assert_eq!(size_of::<LockId>(), 40);
    assert_eq!(size_of::<LockLocation>(), 56);
    assert_eq!(size_of::<LockOrderingViolation>(), 224);
}

#[test]
fn recursive_tracking_pushes_a_duplicate_but_skips_reverse_checks() {
    let a = LazyLockId::new("same");
    let b = LazyLockId::new("same");
    let first = a.id();
    let second = b.id();
    first.with_tracking(|recursive, _| {
        assert!(!recursive && first.is_held());
        assert!(!second.is_held());
        second.with_tracking(|_, issues| {
            assert!(issues.is_empty());
            let snapshot = LockId::held_locks();
            first.with_tracking(|reentered, issues| {
                assert!(reentered && issues.is_empty());
                let stack = LockId::held_locks();
                assert_eq!(stack.len(), 3);
                assert_eq!(stack[0].id, stack[2].id);
                assert_ne!(stack[0].call_location, stack[2].call_location);
            });
            assert_eq!(LockId::held_locks(), snapshot);
        });
    });
    assert!(LockId::held_locks().is_empty());
}

#[test]
fn first_witness_survives_repetition_and_reversals_on_another_thread() {
    let a = LazyLockId::new("a");
    let b = LazyLockId::new("b");
    let c = LazyLockId::new("c");
    let saved = a.id().with_tracking(|_, _| {
        b.id()
            .with_tracking(|_, _| c.id().with_tracking(|_, _| LockId::held_locks()))
    });
    a.run(|_| {
        b.run(|issues| assert!(issues.is_empty()));
    });
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..2 {
                b.run(|_| {
                    c.run(|_| {
                        a.run(|issues| {
                            assert_eq!(issues.len(), 2);
                            for (issue, previous) in issues.iter().zip(&saved[1..]) {
                                assert_eq!(issue.reverse_edge, (saved[0].id, previous.id));
                                assert_eq!(
                                    issue.reverse_witness.a_lock_code_location,
                                    saved[0].call_location
                                );
                                assert_eq!(
                                    issue.reverse_witness.b_lock_code_location,
                                    previous.call_location
                                );
                                assert_eq!(
                                    (issue.lock_a.id, issue.lock_b.id),
                                    (previous.id, saved[0].id)
                                );
                            }
                        });
                    });
                });
            }
        });
    });
}

#[test]
fn lazy_reentry_releases_unused_payload_and_unwinding_restores_stack() {
    struct Mark<'a>(&'a AtomicBool);
    impl Drop for Mark<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let lazy = LazyLockId::new("inner");
    let dropped = AtomicBool::new(false);
    assert!(!lazy.run(|_| {
        let mark = Mark(&dropped);
        assert!(lazy.run(move |_| {
            drop(mark);
            panic!("unexpected reentry")
        }));
        assert!(dropped.load(Ordering::Relaxed));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                assert!(!lazy.id().is_held());
                assert!(!lazy.run(|_| assert!(lazy.id().is_held())));
            });
        });
        assert!(lazy.id().is_held());
    }));
    assert!(catch_unwind(|| lazy.run(|_| panic!("payload"))).is_err());
    assert!(!lazy.id().is_held());
    assert!(!lazy.run(|_| assert_eq!(LockId::held_locks().len(), 1)));
}

#[test]
fn identity_hash_starts_with_serial_despite_the_physical_layout() {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let lock = LockId::new("field order".to_owned());
    let id = lock.identity();
    assert_eq!(std::mem::offset_of!(LockIdentity, serial), 24);
    let mut derived = DefaultHasher::new();
    id.hash(&mut derived);
    let mut fields = DefaultHasher::new();
    id.serial.hash(&mut fields);
    id.location.fln.hash(&mut fields);
    id.location.line.hash(&mut fields);
    assert_eq!(derived.finish(), fields.finish());
}

#[test]
fn stale_name_diagnostic_uses_the_missing_serial() {
    const CHILD: &str = "NODE115_LOCK_NAME_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let lock = LockId::new("removed".to_owned());
        let id = lock.identity();
        drop(lock);
        assert_eq!(
            format!("{id:?}"),
            format!("Id(unknown({0}), {0}, {1:?})", id.serial, id.location)
        );
        println!("missing={}", id.serial);
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "stale_name_diagnostic_uses_the_missing_serial",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let serial = stdout
        .lines()
        .find_map(|s| s.strip_prefix("missing="))
        .unwrap();
    assert_eq!(out.stderr, format!("bad lock_id_ref {serial}\n").as_bytes());
}

#[test]
fn scoped_uses_caller_locations_and_keeps_first_order_after_reversals() {
    let plain = LockId::new("off".to_owned());
    assert_eq!(plain.scoped(|| LockId::held_locks().len()), 0);
    let a = LazyLockId::new("a");
    let b = LazyLockId::new("b");
    let line = line!() + 1;
    let saved = a.id().scoped(|| b.id().scoped(LockId::held_locks));
    assert_eq!(saved.len(), 2);
    for row in &saved {
        assert_eq!(row.call_location.fln, file!());
        assert_eq!(row.call_location.line, line);
    }
    b.id().scoped(|| {
        a.id().scoped(|| assert!(a.id().is_held()));
        a.id().with_tracking(|recursive, issues| {
            assert!(!recursive);
            let [issue] = issues else {
                panic!("missing reverse edge")
            };
            assert_eq!(issue.reverse_edge, (saved[0].id, saved[1].id));
            assert_eq!(
                issue.reverse_witness.a_lock_code_location,
                saved[0].call_location
            );
            assert_eq!(
                issue.reverse_witness.b_lock_code_location,
                saved[1].call_location
            );
        });
        assert!(!a.id().is_held());
    });
    assert!(LockId::held_locks().is_empty());
}

#[test]
fn scoped_restores_the_stack_after_growth_and_recursive_unwinding() {
    fn nest(ids: &[LazyLockId], first: &LockId) {
        if let Some((next, rest)) = ids.split_first() {
            next.id().scoped(|| nest(rest, first));
        } else {
            let held = LockId::held_locks();
            assert_eq!(held.len(), 9);
            let unwound = catch_unwind(|| {
                first.scoped(|| {
                    assert_eq!(LockId::held_locks().len(), 10);
                    panic!("recursive")
                })
            });
            assert_eq!(
                unwound.unwrap_err().downcast_ref::<&str>(),
                Some(&"recursive")
            );
            assert_eq!(LockId::held_locks(), held);
            panic!("outer")
        }
    }
    let ids = [(); 9].map(|_| LazyLockId::new("layer"));
    let failure = catch_unwind(|| nest(&ids, ids[0].id())).unwrap_err();
    assert_eq!(failure.downcast_ref::<&str>(), Some(&"outer"));
    assert!(LockId::held_locks().is_empty());
}

#[test]
fn simultaneous_opposite_orders_keep_exactly_one_witness() {
    let a = LazyLockId::new("a");
    let b = LazyLockId::new("b");
    let ready = std::sync::Barrier::new(2);
    let observe = |first: &LockId, second: &LockId| {
        first.scoped(|| {
            ready.wait();
            second.with_tracking(|_, issues| (LockId::held_locks(), issues.to_vec()))
        })
    };
    let (mut forward, mut reverse) = std::thread::scope(|scope| {
        let left = scope.spawn(|| observe(a.id(), b.id()));
        let right = scope.spawn(|| observe(b.id(), a.id()));
        (left.join().unwrap(), right.join().unwrap())
    });
    if !forward.1.is_empty() {
        std::mem::swap(&mut forward, &mut reverse);
    }
    assert!(forward.1.is_empty());
    let [issue] = reverse.1.as_slice() else {
        panic!("expected one reversal")
    };
    assert_eq!(issue.reverse_edge, (forward.0[0].id, forward.0[1].id));
    assert_eq!(
        issue.reverse_witness.a_lock_code_location,
        forward.0[0].call_location
    );
    assert_eq!(
        issue.reverse_witness.b_lock_code_location,
        forward.0[1].call_location
    );
    assert_eq!(issue.lock_a, reverse.0[0]);
    assert_eq!(issue.lock_b, reverse.0[1]);
}

#[test]
fn worker_probe_runs_inside_tracking_and_unwind_releases_the_row() {
    let disabled = LockId::new("untracked".into());
    assert_eq!(disabled.worker_scope(|| 42, false, || panic!()), 42);
    let lock = LazyLockId::new("tracked");
    let id = lock.id();
    assert!(id.worker_scope(|| id.is_held(), true, || panic!()));
    let checked = AtomicBool::new(false);
    let line = line!() + 1;
    let stack = id.worker_scope(
        || {
            assert!(checked.load(Ordering::Relaxed));
            LockId::held_locks()
        },
        false,
        || {
            assert!(id.is_held());
            checked.store(true, Ordering::Relaxed);
            false
        },
    );
    assert_eq!(stack.len(), 1);
    assert_eq!(stack[0].call_location.line, line);
    assert_eq!(stack[0].call_location.fln, file!());
    let ran = AtomicBool::new(false);
    let aborted = catch_unwind(|| {
        id.worker_scope(
            || ran.store(true, Ordering::Relaxed),
            false,
            || panic!("probe failed"),
        );
    });
    assert!(aborted.is_err());
    assert!(!ran.load(Ordering::Relaxed));
    assert!(!id.is_held());
    let aborted = catch_unwind(|| {
        id.worker_scope(|| panic!("payload failed"), false, || false);
    });
    assert!(aborted.is_err());
    assert!(LockId::held_locks().is_empty());
}

#[test]
fn worker_reports_use_the_external_site_and_do_not_suppress_the_payload() {
    const CHILD: &str = "NODE115_TEST_WORKER_SCOPE";
    if std::env::var_os(CHILD).is_some() {
        let lock = LazyLockId::new("worker");
        for n in 1..=4 {
            assert_eq!(lock.id().worker_scope(|| n, false, || true), n);
        }
        assert_eq!(lock.id().worker_scope(|| 5, false, || true), 5);
        assert!(!lock.id().is_held());
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "worker_reports_use_the_external_site_and_do_not_suppress_the_payload",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    let reports = stderr.lines().collect::<Vec<_>>();
    assert_eq!(reports.len(), 4);
    for (line, count) in reports.iter().zip([1, 2, 4, 1]) {
        assert!(line.starts_with("[error] unexpected rayon thread index @@ [self: LockId"));
        assert!(line.contains("] @ [stack: [LockLocation"));
        assert!(line.ends_with(&format!("]] n_occurrences={count}")));
    }
}
