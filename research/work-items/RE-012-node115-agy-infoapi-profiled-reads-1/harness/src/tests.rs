//! Probe behavior only. The captured node is never executed.
use crate::lock::*;
use parking_lot::RwLock;
use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
    time::Instant,
};

fn lock(tracking: Option<Tracking>) -> Lock<u64> {
    Lock {
        prefix: [0; 5],
        tracking,
        rest: [0; 174],
        sample: true,
        inner: RwLock::new(7),
        enabled: true,
    }
}
fn tracking(writer: u64) -> Option<Tracking> {
    Some(Tracking {
        samples: [0; 30],
        writer: Cell::new(writer),
        origin: Instant::now(),
    })
}
const SITE: Site = Site {
    fln: "a.rs",
    line: 3,
};

#[test]
fn both_paths_return_the_reader_result() {
    for t in [None, tracking(0), tracking(1), tracking(u64::MAX)] {
        let l = lock(t);
        assert_eq!(l.compute_read(|v| v + 1, SITE), 8);
        assert!(l.inner.try_write().is_some());
    }
}

#[test]
fn overlap_needs_a_waiting_writer() {
    let (idle, busy, late) = (tracking(0), tracking(1), tracking(u64::MAX));
    assert_eq!(overlap(idle.as_ref().unwrap(), 0), None);
    let t = busy.as_ref().unwrap();
    assert!(overlap(t, 0).unwrap() >= 0.0);
    assert_eq!(overlap(t, u64::MAX), Some(0.0));
    assert_eq!(overlap(late.as_ref().unwrap(), 0), Some(0.0));
}

#[test]
fn guard_is_released_when_the_reader_panics() {
    for t in [None, tracking(1)] {
        let l = lock(t);
        let r = catch_unwind(AssertUnwindSafe(|| {
            l.compute_read(|_| -> u64 { panic!("reader") }, SITE)
        }));
        assert!(r.is_err());
        assert!(l.inner.try_write().is_some());
    }
}

#[test]
fn scope_runs_once_in_both_modes() {
    for flag in [false, true] {
        let mut n = 0;
        assert_eq!(
            scope(&(1, flag), || {
                n += 1;
                n
            }),
            1
        );
        assert_eq!(n, 1);
    }
}
