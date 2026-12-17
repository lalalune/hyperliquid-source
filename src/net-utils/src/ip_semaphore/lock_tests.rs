use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 19));

fn tracked(local: usize) -> IpSemaphore {
    let mut sem = IpSemaphore::new("gossip_rpc", 2, local);
    let registry = &mut Arc::get_mut(&mut sem.0).unwrap().per_ip_semaphores;
    registry.lock.0.deadlock_detection = true;
    sem
}

#[test]
fn constructor_registers_distinct_named_locks_and_starts_disabled() {
    let sem = IpSemaphore::new("consensus_rpc", 32, 4);
    let other = IpSemaphore::new("consensus_rpc", 32, 4);
    let lock = &sem.0.per_ip_semaphores.lock.0;
    assert!(!lock.deadlock_detection);
    assert!(format!("{:?}", lock.identity()).contains("consensus_rpc_ip_semaphore"));
    assert_ne!(lock.identity(), other.0.per_ip_semaphores.lock.0.identity());
    assert_eq!(size_of::<LockSite>(), 40);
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

#[test]
fn tracked_acquisition_shares_the_order_graph_and_preserves_the_outer_stack() {
    let sem = tracked(1);
    let lock = &sem.0.per_ip_semaphores.lock.0;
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
    let lock = &sem.0.per_ip_semaphores.lock.0;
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
    let registry = &sem.0.per_ip_semaphores;
    let site = code_location(Location::caller());
    let request = Request {
        registry,
        ip: &IP,
        site: &site,
    };
    drop(registry.lock.run(request, skip_check).unwrap());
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
    let registry = &mut Arc::get_mut(&mut sem.0).unwrap().per_ip_semaphores;
    assert!(registry.profile.enabled);
    for enabled in [false, true] {
        registry.profile.enabled = enabled;
        for allow in [false, true] {
            for decision in [false, true] {
                let mut seen = None;
                let passed = registry.profile.finish_sample(
                    allow,
                    |divisor| {
                        seen = Some(divisor.get());
                        decision
                    },
                    7_u8,
                );
                assert_eq!(passed, 7);
                assert_eq!(seen, (enabled && allow).then_some(50));
            }
        }
    }
    assert!(sample_one_in(std::num::NonZeroUsize::MIN));
}
