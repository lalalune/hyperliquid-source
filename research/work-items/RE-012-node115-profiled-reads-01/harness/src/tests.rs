//! These run only the probe: value, guard release and the overlap arithmetic.
use crate::{lock::*, model::*, reads::*};
use parking_lot::RwLock;
use std::time::{Duration, Instant};

fn lock<S>(tracked: Option<u64>, state: S) -> Lock<S> {
    let tracking = tracked.map(|w| Tracking {
        samples: [0; 30],
        writer: w.into(),
        origin: Instant::now() - Duration::from_secs(1),
    });
    Lock { prefix: [0; 5], tracking, rest: [0; 174], sample: true, inner: RwLock::new(state), enabled: true }
}
const SITE: Site = Site { fln: "probe", line: 1 };

#[test]
fn layout() {
    assert_eq!(std::mem::offset_of!(Lock<State>, enabled), 0xb20);
    assert_eq!(std::mem::offset_of!(Lock<Mapped>, enabled), 0x718);
    assert_eq!(std::mem::offset_of!(Lock<Clocked>, enabled), 0x6f0);
    assert_eq!(std::mem::offset_of!(Lock<[u64; 3]>, sample), 0x6a0);
}
#[test]
fn values_on_both_paths() {
    for tracked in [None, Some(0), Some(1), Some(u64::MAX)] {
        let l = lock(tracked, Clocked { count: 4, time: 2.5, opaque: [0; 5], last: 7 });
        for id in [(0, false), (9, true)] {
            assert_eq!(w_4fbde20(&id, &l, &SITE), (4, 2.5));
            assert_eq!(w_4fc1160(&id, &l, &SITE), 7);
            assert!(l.inner.try_write().is_some());
        }
    }
}
#[test]
fn overlap_bounds() {
    let l = lock(Some(0), ());
    let t = l.tracking.as_ref().unwrap();
    assert_eq!(overlap(t, 0), None);
    let late = lock(Some(u64::MAX), ());
    assert_eq!(overlap(late.tracking.as_ref().unwrap(), 0), Some(0.0));
    let early = lock(Some(1), ());
    assert!(overlap(early.tracking.as_ref().unwrap(), 0).unwrap() >= 1.0);
}
#[test]
fn guard_is_released_on_unwind() {
    let l = lock(Some(1), Fourfold { first: Four([1; 4]), a: Three([0; 3]), b: Three([0; 3]), c: Three([0; 3]) });
    let x = Fourfold { first: Four([1; 4]), a: Three([0; 3]), b: Three([0; 3]), c: Three([0; 3]) };
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| r_4fc7980(&(0, false), &l, &x, &SITE)));
    assert!(r.is_err() && l.inner.try_write().is_some());
}
