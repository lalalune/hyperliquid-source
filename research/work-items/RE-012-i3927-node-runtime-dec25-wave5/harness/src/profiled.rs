//! Read path of the profiled reader-writer lock. Opaque spans have no inferred contents.
use base::{CodeLocation, Samples, Stamp, record, reports_slow_locks, sample_one_in, writer};
use parking_lot::{Mutex, RwLock, RwLockReadGuard};
use std::{hint::black_box, num::NonZeroUsize, sync::LazyLock, time::Instant};

/// Stand-in for the lazy value at 0x64f01c0.
static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

#[repr(C)]
pub struct Tracking {
    samples: Mutex<Samples>,
    writer: Stamp,
    origin: Instant,
}

#[repr(C)]
pub struct Profiled<S> {
    prefix: [u64; 5],
    tracking: Option<Tracking>,
    middle: [u64; 174],
    sample: bool,
    inner: RwLock<S>,
    enabled: bool,
}

#[inline(always)]
fn finite(seconds: f64) -> f64 {
    if seconds.is_finite() { seconds } else { 0.0 }
}

/// The instants are passed by value, which the first measured interval requires.
#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    finite(end.duration_since(start).as_secs_f64())
}

#[inline(always)]
fn nanos(t: &Tracking) -> u64 {
    t.origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}

/// Part of a tracked read that overlapped a waiting writer.
#[inline(always)]
fn overlap(t: &Tracking, enter: u64) -> Option<f64> {
    let writer = writer(&t.writer);
    if writer != 0 { Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9) } else { None }
}

#[inline(always)]
fn measure<S, R>(l: &Profiled<S>, f: impl FnOnce(RwLockReadGuard<'_, S>) -> R) -> (f64, f64, R) {
    let start = Instant::now();
    let guard = l.inner.read();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let r = f(guard);
    let held = finite(acquired.elapsed().as_secs_f64());
    (wait, held, r)
}

impl<S> Profiled<S> {
    #[inline(always)]
    fn finish_sample<X>(&self, allow: bool, timed: X) -> X {
        if allow && self.sample {
            let _ = sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }

    #[inline(always)]
    pub fn compute_read<T>(&self, read: impl FnOnce(&S) -> T, site: CodeLocation) -> T {
        self.timed(self.enabled, &site, read)
    }

    #[inline(always)]
    fn timed<T>(&self, allow: bool, site: &CodeLocation, read: impl FnOnce(&S) -> T) -> T {
        let tracking = &self.tracking;
        let (wait, held, (value, blocked)) = self.finish_sample(
            allow,
            measure(self, |guard| {
                let Some(t) = tracking else {
                    return (read(&guard), None);
                };
                let enter = nanos(t);
                let value = read(&guard);
                (value, overlap(t, enter))
            }),
        );
        if let Some(t) = tracking
            && let Some(o) = blocked
        {
            record(&t.samples, *site, o);
        }
        if wait + held > 3.0 && reports_slow_locks() {
            LazyLock::force(&REPORT);
        }
        value
    }
}
