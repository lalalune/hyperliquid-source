use super::*;
use chrono::TimeDelta;
use std::{
    cell::Cell,
    net::{Ipv4Addr, Ipv6Addr},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Barrier,
};

fn ip(last: u8) -> IpAddr {
    Ipv4Addr::new(192, 0, 2, last).into()
}

// Feed the UTC read, leaving the actual gate in place even on rejection.
thread_local! {
    static NEXT_SAMPLE: Cell<Option<NaiveDateTime>> = const { Cell::new(None) };
}

pub(super) fn utc_now() -> NaiveDateTime {
    NEXT_SAMPLE
        .take()
        .unwrap_or_else(node115_base::time::utc_now)
}

fn acquire_at(
    r: &mut Registry,
    ip: IpAddr,
    now: NaiveDateTime,
) -> Result<OwnedSemaphorePermit, TryAcquireError> {
    assert!(NEXT_SAMPLE.replace(Some(now)).is_none());
    let result = r.acquire(&ip);
    assert!(NEXT_SAMPLE.take().is_none());
    result
}

#[test]
fn global_precedence_lazy_local_validation_and_unwind_refund() {
    let max = usize::MAX >> 3;
    assert!(catch_unwind(|| IpSemaphore::new("bad", max + 1, 1)).is_err());
    let disabled = IpSemaphore::new("disabled", 0, max + 1);
    assert_eq!(
        disabled.try_acquire(ip(1)).unwrap_err(),
        SemaphoreError::GlobalExhausted
    );
    assert!(
        disabled
            .0
            .per_ip_semaphores
            .lock_registry()
            .cadence
            .tick(&NaiveDateTime::MIN)
    );
    disabled.close();
    assert_eq!(
        disabled.try_acquire(ip(1)).unwrap_err(),
        SemaphoreError::Closed
    );
    let sem = IpSemaphore::new("bad-local", max, max + 1);
    for _ in 0..2 {
        assert!(catch_unwind(AssertUnwindSafe(|| sem.try_acquire(ip(1)))).is_err());
        assert_eq!(sem.global_available(), max);
        assert_eq!(sem.ip_in_use(ip(1)), 0);
    }
    let sem = IpSemaphore::new("zero", 1, 0);
    assert_eq!(
        sem.try_acquire(ip(2)).unwrap_err(),
        SemaphoreError::IpExhausted
    );
    assert_eq!(sem.global_available(), 1);
    assert!(
        sem.0
            .per_ip_semaphores
            .lock_registry()
            .map
            .get(&ip(2))
            .is_some()
    );
}

#[test]
fn first_timestamp_strict_deadline_rollback_and_saturation() {
    let mut cadence = Registry::new(1).cadence;
    let start = NaiveDateTime::default() - TimeDelta::nanoseconds(1);
    let boundary = start + TimeDelta::seconds(60);
    assert!(cadence.tick(&(start)));
    for t in [
        start,
        start - TimeDelta::days(1),
        boundary - TimeDelta::nanoseconds(1),
        boundary,
    ] {
        assert!(!cadence.tick(&(t)));
    }
    let after = boundary + TimeDelta::nanoseconds(1);
    assert!(cadence.tick(&(after)));
    assert!(!cadence.tick(&(after + TimeDelta::seconds(60))));
    let almost_max = NaiveDateTime::MAX - TimeDelta::seconds(1);
    assert!(cadence.tick(&(almost_max)));
    assert!(!cadence.tick(&(NaiveDateTime::MAX)));
}

#[test]
fn sweep_precedes_lookup_and_preserves_live_owners() {
    let mut r = Registry::new(1);
    let t = NaiveDateTime::default();
    let held = acquire_at(&mut r, ip(1), t).unwrap();
    drop(acquire_at(&mut r, ip(2), t).unwrap());
    let original = Arc::downgrade(r.map.get(&ip(2)).unwrap());
    let boundary = t + TimeDelta::seconds(60);
    drop(acquire_at(&mut r, ip(2), boundary).unwrap());
    assert!(original.upgrade().is_some());
    let after = boundary + TimeDelta::nanoseconds(1);
    drop(acquire_at(&mut r, ip(2), after).unwrap());
    assert!(original.upgrade().is_none());
    assert!(matches!(
        acquire_at(&mut r, ip(1), after),
        Err(TryAcquireError::NoPermits)
    ));
    drop(held);
    drop(acquire_at(&mut r, ip(2), after + TimeDelta::seconds(61)).unwrap());
    assert!(r.map.get(&ip(1)).is_none());
}

#[test]
fn sweep_across_tree_and_sorted_ring_thresholds() {
    let mut r = Registry::new(1);
    let t = NaiveDateTime::default();
    let mut held = Vec::new();
    for i in (0..64).rev() {
        held.push(acquire_at(&mut r, ip(i), t).unwrap());
    }
    assert!(!r.map.is_large());
    assert!(acquire_at(&mut r, ip(20), t).is_err());
    assert!(!r.map.is_large());
    drop(acquire_at(&mut r, ip(64), t).unwrap());
    assert!(r.map.is_large());
    held.truncate(32);
    let t = t + TimeDelta::seconds(61);
    assert!(acquire_at(&mut r, ip(63), t).is_err());
    assert_eq!(r.map.len(), 32);
    assert!(r.map.is_large());
    held.pop();
    assert!(acquire_at(&mut r, ip(63), t + TimeDelta::seconds(61)).is_err());
    assert_eq!(r.map.len(), 31);
    assert!(!r.map.is_large());
    assert_eq!(
        r.map.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        (33..64).map(ip).collect::<Vec<_>>()
    );
}

#[test]
fn wrapped_ring_and_tree_prune_only_the_exact_limit() {
    use std::collections::VecDeque;

    let keys = [
        ip(1),
        ip(2),
        ip(255),
        IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
        "2001:db8::ff".parse().unwrap(),
        "2001:db8::100".parse().unwrap(),
    ];
    for tree in [false, true] {
        let mut registry = Registry::new(2);
        let t = NaiveDateTime::default();
        assert!(registry.cadence.tick(&(t)));
        let mut ring = VecDeque::with_capacity(8);
        // Keep the first real key in the ring while advancing the head.
        for _ in 0..5 {
            ring.push_back((ip(0), Arc::new(Semaphore::new(0))));
        }
        ring.push_back((keys[0], Arc::new(Semaphore::new(1))));
        ring.drain(..5);
        // Three available permits deliberately exceed the configured limit.
        for (key, available) in keys[1..].iter().zip([2, 0, 2, 3, 0]) {
            ring.push_back((*key, Arc::new(Semaphore::new(available))));
        }
        assert!(!ring.as_slices().1.is_empty());
        ring[1].1.close();
        let owners: Vec<_> = ring.iter().map(|(_, sem)| Arc::downgrade(sem)).collect();
        registry.map = if tree {
            L1Map::Large(ring.into_iter().collect())
        } else {
            L1Map::Small(ring)
        };
        assert!(matches!(
            acquire_at(&mut registry, keys[5], t + TimeDelta::seconds(61)),
            Err(TryAcquireError::NoPermits)
        ));
        assert!(!registry.map.is_large());
        assert_eq!(
            registry.map.iter().map(|(key, _)| *key).collect::<Vec<_>>(),
            [keys[0], keys[2], keys[4], keys[5]]
        );
        for (index, old) in owners.iter().enumerate() {
            assert_eq!(old.upgrade().is_none(), matches!(index, 1 | 3));
        }
    }
}

#[test]
fn competing_clones_share_limits_and_close_survives_refunds() {
    let sem = IpSemaphore::new("gossip_rpc", 16, 2);
    let gate = Barrier::new(9);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let handle = sem.clone();
                let gate = &gate;
                scope.spawn(move || {
                    gate.wait();
                    handle.try_acquire(ip(1))
                })
            })
            .collect();
        gate.wait();
        let results: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|x| x.is_ok()).count(), 2);
        assert_eq!(
            results
                .iter()
                .filter(|x| matches!(x, Err(SemaphoreError::IpExhausted)))
                .count(),
            6
        );
        assert_eq!(sem.global_available(), 14);
        let ipv6 = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
        let other = sem.try_acquire(ipv6).unwrap();
        assert_eq!(sem.ip_in_use(ip(1)), 2);
        assert_eq!(sem.ip_in_use(ipv6), 1);
        sem.clone().close();
        drop((other, results));
    });
    assert_eq!(sem.global_available(), 16);
    assert_eq!(
        sem.try_acquire(Ipv6Addr::LOCALHOST.into()).unwrap_err(),
        SemaphoreError::Closed
    );
}

#[cfg(feature = "tokio-permits")]
#[test]
fn native_permits_have_independent_lifetimes_and_two_error_tags() {
    let sem = IpSemaphore::new("consensus_rpc", 32, 4);
    let mut permits = Vec::new();
    for _ in 0..4 {
        permits.push(sem.try_acquire_owned(&ip(1)).unwrap());
    }
    assert_eq!(
        sem.try_acquire_owned(&ip(1)).unwrap_err(),
        TryAcquireError::NoPermits
    );
    assert_eq!(sem.global_available(), 28);
    let (global, local) = permits.pop().unwrap();
    drop(global);
    assert_eq!(sem.global_available(), 29);
    assert_eq!(sem.ip_in_use(ip(1)), 4);
    drop(local);
    assert_eq!(sem.ip_in_use(ip(1)), 3);
    sem.close();
    assert_eq!(
        sem.try_acquire_owned(&ip(2)).unwrap_err(),
        TryAcquireError::Closed
    );
    drop(sem);
    drop(permits);
}

// 0x47710e0 and the closure body 0x4771660 pass threshold 1.0 to 0x1548bb0,
// then write Some(0.8) or Some(0.5) at +0 and set the flag at +0x25c.
#[test]
fn profile_observers_match_the_constructor_and_compute_closure() {
    let sem = IpSemaphore::new("gossip_rpc", 16, 2);
    let per_ip = &sem.0.per_ip_semaphores;
    #[cfg(feature = "tokio-permits")]
    let acquire = per_ip.profile.acquire.lock().clone();
    #[cfg(not(feature = "tokio-permits"))]
    let acquire = per_ip.profile.acquire.lock().unwrap().clone();
    let expected = |name: &str, secondary| Observer {
        name: name.to_owned(),
        threshold: 1.0,
        secondary: Some(secondary),
        alert: true,
    };
    assert_eq!(
        acquire,
        expected("profiled_mutex/gossip_rpc_ip_semaphore/acquire_all", 0.8)
    );
    assert_eq!(
        per_ip.compute_observer("prune"),
        expected("profiled_mutex/gossip_rpc_ip_semaphore/compute/prune", 0.5)
    );
    assert!(per_ip.profile.enabled);
}

#[test]
fn exhausted_ip_still_advances_the_sweep_deadline() {
    let mut registry = Registry::new(1);
    let start = NaiveDateTime::default();
    let period = TimeDelta::seconds(60);
    let step = TimeDelta::nanoseconds(1);
    let held = acquire_at(&mut registry, ip(1), start).unwrap();
    drop(acquire_at(&mut registry, ip(2), start).unwrap());

    // #115 sweeps at 0x4784abd before testing local exhaustion at 0x4784b14.
    let sweep = start + period + step;
    for (now, retained) in [(start + period, true), (sweep, false)] {
        assert!(matches!(
            acquire_at(&mut registry, ip(1), now),
            Err(TryAcquireError::NoPermits)
        ));
        assert_eq!(registry.map.get(&ip(2)).is_some(), retained);
    }

    // Rejection commits the new deadline even after the permit returns.
    drop(held);
    drop(acquire_at(&mut registry, ip(2), sweep + period).unwrap());
    assert!(registry.map.get(&ip(1)).is_some());
    drop(acquire_at(&mut registry, ip(2), sweep + period + step).unwrap());
    assert!(registry.map.get(&ip(1)).is_none());
}
