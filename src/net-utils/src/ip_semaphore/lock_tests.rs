use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 19));

fn tracked(local: usize) -> IpSemaphore {
    let mut sem = IpSemaphore::new("gossip_rpc", 2, local);
    let registry = &mut Arc::get_mut(&mut sem.0).unwrap().per_ip_semaphore_map;
    registry.lock.deadlock_detection = true;
    sem
}

#[test]
fn constructor_registers_distinct_named_locks_and_starts_disabled() {
    let sem = IpSemaphore::new("consensus_rpc", 32, 4);
    let other = IpSemaphore::new("consensus_rpc", 32, 4);
    let lock = &sem.0.per_ip_semaphore_map.lock;
    assert!(!lock.deadlock_detection);
    let registered = lock.identity().location;
    assert!(registered.fln.ends_with("ip_semaphore.rs"));
    assert_eq!(registered.line, 28);
    assert_eq!(
        registered,
        other.0.per_ip_semaphore_map.lock.identity().location
    );
    assert_eq!(sem.metric_name(), "consensus_rpc_ip_semaphore");
    assert!(format!("{:?}", lock.identity()).contains(sem.metric_name()));
    assert_ne!(
        lock.identity(),
        other.0.per_ip_semaphore_map.lock.identity()
    );
    assert_eq!(size_of::<LockId>(), 40);
    assert_eq!(size_of::<node115_base::lock_id::LockLocation>(), 56);
    assert_eq!(
        size_of::<node115_base::lock_id::LockOrderingViolation>(),
        224
    );
    assert_eq!(std::mem::offset_of!(LockId, deadlock_detection), 32);
    assert!(LockId::held_locks().is_empty());
    drop(sem.try_acquire(IP).unwrap());
    assert!(LockId::held_locks().is_empty());
}

#[cfg(feature = "tokio-permits")]
#[test]
fn native_pool_retains_three_labels_after_the_borrowed_name_expires() {
    let mut input = String::from("relay/東京\0west");
    let pool = Pool::new(Semaphore::MAX_PERMITS, usize::MAX, &input);
    input.clear();
    drop(input);
    assert_eq!(pool.global.available_permits(), (1 << 61) - 1);
    assert_eq!(Arc::strong_count(&pool.global), 1);
    let per_ip = &pool.per_ip_semaphore_map;
    assert_eq!(per_ip.lock_registry().limit, usize::MAX);
    let identity = per_ip.lock.identity();
    assert!(format!("{identity:?}").contains("relay/東京\0west_ip_semaphore"));
    per_ip.profile.acquire.lock().check_initial(
        "profiled_mutex/relay/東京\0west_ip_semaphore/acquire_all",
        0.8,
    );
    let compute = (per_ip.profile.compute)("read".to_owned());
    let weak = Arc::downgrade(&pool.global);
    drop(pool);
    assert!(weak.upgrade().is_none());
    compute.check_initial(
        "profiled_mutex/relay/東京\0west_ip_semaphore/compute/read",
        0.5,
    );
}

#[test]
fn tracked_acquisition_shares_the_order_graph_and_preserves_the_outer_stack() {
    let sem = tracked(1);
    let lock = &sem.0.per_ip_semaphore_map.lock;
    let mut outer = LockId::new("outer".into());
    outer.deadlock_detection = true;
    outer.with_tracking(|_, _| {
        let before = LockId::held_locks();
        let held = sem.try_acquire(IP).unwrap();
        assert_eq!(LockId::held_locks(), before);
        assert_eq!(
            sem.try_acquire(IP).unwrap_err(),
            SemaphoreError::IpExhausted
        );
        assert_eq!(LockId::held_locks(), before);
        drop(held);
    });
    lock.with_tracking(|_, _| {
        outer.with_tracking(|recursive, violations| {
            assert!(!recursive);
            assert_eq!(violations.len(), 1);
            let v = violations[0];
            assert_eq!(v.reverse_edge, (outer.identity(), lock.identity()));
            let site = v.reverse_witness.b_lock_code_location;
            assert!(site.fln.ends_with("ip_semaphore.rs"));
            assert_eq!(site.line, 37);
        });
    });
    assert!(LockId::held_locks().is_empty());
}

#[test]
fn recursion_balances_on_unwind_and_the_global_permit_is_returned() {
    let sem = tracked((usize::MAX >> 3) + 1);
    let lock = &sem.0.per_ip_semaphore_map.lock;
    lock.with_tracking(|_, _| {
        let before = LockId::held_locks();
        assert!(catch_unwind(AssertUnwindSafe(|| sem.try_acquire(IP))).is_err());
        assert_eq!(LockId::held_locks(), before);
        assert_eq!(sem.global_available(), 2);
    });
    assert!(LockId::held_locks().is_empty());
}

#[cfg(feature = "tokio-permits")]
#[track_caller]
fn count_after_acquisition(sem: &IpSemaphore, skip_check: bool) -> Option<u64> {
    let registry = &sem.0.per_ip_semaphore_map;
    let site = code_location(Location::caller());
    let request = Request {
        registry,
        ip: &IP,
        site: &site,
    };
    drop(LockSite(&registry.lock).run(request, skip_check).unwrap());
    assert!(LockId::held_locks().is_empty());
    // #115 counts at the caller, so the first external observation is
    // count two exactly when the acquisition already recorded a warning.
    node115_base::occurrences::occurrence(site, Instant::now())
}

#[cfg(feature = "tokio-permits")]
#[test]
fn warning_requires_an_enabled_lock_a_worker_and_a_clear_skip_flag() {
    let sem = tracked(1);
    assert!(!on_rayon_worker());
    assert_eq!(count_after_acquisition(&sem, false), Some(1));
    let pool = rayon_core::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    pool.install(|| {
        assert_eq!(rayon_core::current_thread_index(), Some(0));
        let disabled = IpSemaphore::new("gossip_rpc", 2, 1);
        assert_eq!(count_after_acquisition(&disabled, false), Some(1));
        assert_eq!(count_after_acquisition(&sem, true), Some(1));
        assert_eq!(count_after_acquisition(&sem, false), Some(2));
    });
}

#[cfg(feature = "tokio-permits")]
#[test]
fn post_unlock_draw_requires_both_flags_and_discards_the_decision() {
    let mut sem = IpSemaphore::new("consensus_rpc", 1, 1);
    let registry = &mut Arc::get_mut(&mut sem.0).unwrap().per_ip_semaphore_map;
    assert!(registry.profile.sample_timing);
    for enabled in [false, true] {
        registry.profile.sample_timing = enabled;
        for allow in [false, true] {
            for decision in [false, true] {
                let mut seen = None;
                let passed = registry.profile.finish_sample(allow, |divisor| {
                    seen = Some(divisor.get());
                    decision
                }, 7_u8);
                assert_eq!(passed, 7);
                assert_eq!(seen, (enabled && allow).then_some(50));
            }
        }
    }
    assert!(sample_one_in(std::num::NonZeroUsize::MIN));
}

#[test]
fn wait_and_hold_use_the_middle_read_as_their_shared_endpoint() {
    let base = Instant::now();
    let registry = Mutex::new(Registry::new(1));
    for (start, acquired, done, wait, hold) in [
        (0, 125, 2250, 0.125, 2.125),
        (125, 0, 125, 0.0, 0.125),
        (0, 125, 124, 0.125, 0.0),
        (0, 0, 0, 0.0, 0.0),
    ] {
        let mut clock = [start, acquired, done].into_iter();
        let got = PerIp::measure(
            &registry,
            || base + std::time::Duration::from_millis(clock.next().unwrap()),
            |state| state.limit,
        );
        assert_eq!(got, (1, wait, hold));
        assert!(clock.next().is_none());
    }
}

#[cfg(feature = "tokio-permits")]
#[test]
fn clock_failures_release_the_guard_and_any_new_permit() {
    let sem = IpSemaphore::new("consensus_rpc", 32, 1);
    let state = &sem.0.per_ip_semaphore_map.state;
    for fail_at in 1..=3 {
        let mut read = 0;
        let aborted = catch_unwind(AssertUnwindSafe(|| {
            PerIp::measure(
                state,
                || {
                    read += 1;
                    assert_eq!(state.is_locked(), read == 2);
                    if read == 3 {
                        assert_eq!(sem.ip_in_use(IP), 1);
                    }
                    if read == fail_at {
                        panic!("injected monotonic clock failure")
                    }
                    Instant::now()
                },
                |mut guard| guard.acquire_with_clock(&IP, utc_now),
            )
        }));
        assert_eq!(
            aborted.unwrap_err().downcast_ref::<&str>(),
            Some(&"injected monotonic clock failure")
        );
        assert!(!state.is_locked());
        assert_eq!(sem.ip_in_use(IP), 0);
    }
    let aborted = catch_unwind(AssertUnwindSafe(|| {
        PerIp::measure(state, Instant::now, |mut guard| {
            guard.acquire_with_clock(&IP, || panic!("injected UTC failure"))
        })
    }));
    assert!(aborted.is_err());
    assert!(!state.is_locked());
    assert_eq!(sem.ip_in_use(IP), 0);
}

#[cfg(feature = "tokio-permits")]
#[test]
fn sampler_sees_an_unlocked_registry_and_an_owned_permit() {
    let sem = IpSemaphore::new("gossip_rpc", 16, 1);
    let per_ip = &sem.0.per_ip_semaphore_map;
    let site = code_location(Location::caller());
    let mut saw_live_permit = false;
    let aborted = catch_unwind(AssertUnwindSafe(|| {
        PerIp::timed_acquire(
            &per_ip.profile,
            &per_ip.state,
            |mut guard| guard.acquire_with_clock(&IP, utc_now),
            site,
            true,
            |divisor| {
                assert_eq!(divisor.get(), 50);
                assert!(!per_ip.state.is_locked());
                assert_eq!(sem.ip_in_use(IP), 1);
                saw_live_permit = true;
                panic!("injected sample failure")
            },
        )
    }));
    assert!(aborted.is_err() && saw_live_permit);
    assert_eq!(sem.ip_in_use(IP), 0);
    drop(sem.try_acquire(IP).unwrap());
}

#[test]
fn occupied_slots_do_not_revalidate_capacity_in_either_representation() {
    for large in [false, true] {
        let mut registry = Registry::new(2);
        if large {
            for n in 0..65 {
                let ip = std::net::Ipv4Addr::new(192, 0, 2, n).into();
                registry.map.insert(ip, Arc::new(Semaphore::new(2)));
            }
        }
        let first = local_semaphore(registry.map.entry(IP), &2).clone();
        assert_eq!(registry.map.is_large(), large);
        let again = local_semaphore(registry.map.entry(IP), &usize::MAX);
        assert!(Arc::ptr_eq(again, &first));
        let missing = std::net::Ipv6Addr::LOCALHOST.into();
        let before = registry.map.len();
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                local_semaphore(registry.map.entry(missing), &usize::MAX);
            }))
            .is_err()
        );
        assert_eq!(registry.map.len(), before);
        assert!(registry.map.get(&missing).is_none());
    }
}

#[cfg(feature = "tokio-permits")]
#[test]
fn worker_reports_include_the_live_stack_on_success_and_rejection() {
    // A fresh process isolates the shared caller counter at ip_semaphore.rs:37
    // from other tests. The worker must still release both guards on rejection.
    const CHILD: &str = "NODE115_TEST_IP_LOCK_REPORTS";
    if std::env::var_os(CHILD).is_some() {
        let pool = rayon_core::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        pool.install(|| {
            let mut outer = LockId::new("outer".into());
            outer.deadlock_detection = true;
            let sem = tracked(1);
            outer.scoped(|| {
                let before = LockId::held_locks();
                let first = sem.try_acquire(IP).unwrap();
                for _ in 0..2 {
                    assert_eq!(
                        sem.try_acquire(IP).unwrap_err(),
                        SemaphoreError::IpExhausted
                    );
                    assert_eq!(sem.global_available(), 1);
                    assert_eq!(LockId::held_locks(), before);
                }
                let second = sem
                    .try_acquire(std::net::Ipv6Addr::LOCALHOST.into())
                    .unwrap();
                assert_eq!(
                    sem.try_acquire(IP).unwrap_err(),
                    SemaphoreError::GlobalExhausted
                );
                assert_eq!(LockId::held_locks(), before);
                drop((first, second));
                assert_eq!(sem.global_available(), 2);
            });
            assert!(LockId::held_locks().is_empty());
        });
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "ip_semaphore::lock_tests::worker_reports_include_the_live_stack_on_success_and_rejection",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
    let reports = stderr.lines().collect::<Vec<_>>();
    assert_eq!(reports.len(), 3, "{stderr}");
    for (line, count) in reports.iter().zip([1, 2, 4]) {
        assert!(line.starts_with("[error] unexpected rayon thread index @@ [self: LockId"));
        let (_, stack) = line.split_once("] @ [stack: [").unwrap();
        assert_eq!(stack.matches("LockLocation").count(), 2, "{line}");
        let (_, inner) = stack.split_once("Id(outer,").unwrap();
        assert!(inner.contains("Id(gossip_rpc_ip_semaphore,"));
        assert!(inner.contains("ip_semaphore.rs\", line: 37"));
        assert!(line.ends_with(&format!("]] n_occurrences={count}")));
    }
}
