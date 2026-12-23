//! These run only the probe: values, guard release and message suppression.
use crate::{lock::*, model::*, reads::*, tracker::Tracker, writes::*};
use parking_lot::{Mutex, RwLock};
use sampler::{Filter, Pending};
use std::{
    net::Ipv4Addr,
    sync::{Arc, atomic::AtomicU64},
    time::{Duration, Instant},
};

fn lock<S>(tracked: Option<u64>, state: S) -> Lock<S> {
    let tracking = tracked.map(|w| Tracking {
        samples: Mutex::new([0; 29]),
        writer: w.into(),
        origin: Instant::now() - Duration::from_secs(1),
    });
    Lock {
        prefix: [0; 5], tracking, middle: [0; 89], sample_writes: true, rest: [0; 84], sample: true,
        inner: RwLock::new(state), enabled: true,
    }
}
const SITE: Site = Site { fln: "probe", line: 1 };
const PATHS: [(Option<u64>, Id); 4] = [(None, (0, false)), (Some(0), (1, true)), (Some(1), (0, false)), (Some(u64::MAX), (2, true))];

fn watched<T>(value: T, failed: bool) -> Tracker<T> {
    Tracker { head: [0; 3], value, error: failed.then(|| anyhow::anyhow!("no file")), tail: [0; 2] }
}

#[test]
fn layout() {
    use std::mem::offset_of;
    assert_eq!(offset_of!(Lock<Buffered>, enabled), 0x718);
    assert_eq!(offset_of!(Lock<WatchedList>, enabled), 0x730);
    assert_eq!(offset_of!(Lock<WatchedFilter>, enabled), 0x718);
    assert_eq!(offset_of!(Lock<Vec<Row>>, enabled), 0x6c8);
    assert_eq!((offset_of!(Lock<[u64; 7]>, sample_writes), offset_of!(Lock<[u64; 7]>, sample)), (0x3f8, 0x6a0));
    assert_eq!((size_of::<Row>(), offset_of!(WatchedFilter, value), offset_of!(WatchedFilter, error)), (0x78, 0x18, 0x50));
    assert_eq!((offset_of!(WatchedList, value), offset_of!(WatchedList, error)), (0x18, 0x68));
}
#[test]
fn reads() {
    let ip = Ipv4Addr::new(10, 1, 2, 3);
    for (tracked, id) in PATHS {
        let l = lock(tracked, Buffered { bytes: vec![1, 2, 3], opaque: [0; 10] });
        assert_eq!(w_4fc5780(&id, &l, &SITE), [1, 2, 3]);
        assert!(l.inner.try_write().is_some());
        for failed in [false, true] {
            let l = lock(tracked, watched(Listed { ips: vec![Ipv4Addr::LOCALHOST, ip], opaque: [0; 7] }, failed));
            assert!(r_4fbebe0(&id, &l, &ip, &SITE));
            assert!(!r_4fbebe0(&id, &l, &Ipv4Addr::BROADCAST, &SITE));
            for (words, known) in [([0; 7], None), ([0, 1, 0, 0, 0, 0, 0], Some(true)), ([0, 1, 1, 0, 0, 0, 0], Some(false))] {
                let l = lock(tracked, watched(Filter(words), failed));
                assert_eq!(r_4fc72a0(&id, &l, &ip, &SITE), known == Some(true));
                for other in [false, true] {
                    let mut pending = Pending(vec![]);
                    assert_eq!(r_4fbf270(&id, &l, &ip, &mut pending, &[7; 20], &9, &other, &SITE), known.unwrap_or(other));
                    assert_eq!(pending.0, if known.is_none() { vec![([7; 20], 9)] } else { vec![] });
                }
                assert!(l.inner.try_write().is_some());
            }
        }
    }
}
#[test]
fn writes() {
    for (tracked, _) in PATHS {
        let (old, new) = (Arc::new(AtomicU64::new(1)), Arc::new(AtomicU64::new(2)));
        let l = lock(tracked, old.clone());
        w_2a5cc50(&l, new.clone(), &SITE);
        assert_eq!((Arc::strong_count(&old), Arc::strong_count(&new)), (1, 2));
        assert!(l.inner.try_write().is_some());
        if let Some(t) = &l.tracking {
            assert_eq!(sampler::writer(&t.writer), 0);
        }
        let l = lock(tracked, vec![Row { parts: Default::default(), rest: [1; 3] }]);
        w_2a5c2e0(&l, vec![], &SITE);
        assert!(l.inner.read().is_empty());
    }
}
#[test]
fn guard_is_released_on_unwind() {
    let l = lock(Some(1), [3; 7]);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w_4fccd50(&l, &[0; 20], &SITE)));
    assert!(r.is_err() && l.inner.try_write().is_some());
    let l = lock(Some(1), watched(Filter([5; 7]), false));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| r_4fc72a0(&(0, false), &l, &Ipv4Addr::LOCALHOST, &SITE)));
    assert!(r.is_err() && l.inner.try_write().is_some());
}
